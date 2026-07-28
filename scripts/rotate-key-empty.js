#!/usr/bin/env node
/**
 * Rotate the master key - ONLY when the database holds no data.
 *
 *     npm run key:rotate-empty -- --check      report whether it is safe, change nothing
 *     npm run key:rotate-empty -- --confirm    do it
 *
 * ===========================================================================
 *  WHY THIS EXISTS ALONGSIDE THE DISABLED key:rotate
 * ===========================================================================
 * scripts/rotate-key.js is deliberately fail-closed and refuses to run. Its
 * reasoning is correct: the master key derives nine independent sub-keys, and the
 * old rotator migrated only candidate and resume rows. Everything else - the audit
 * chain, the allowlist hashes, the signed heads, the sealed backups - would have
 * been left keyed to a master key that no longer existed. Silently unusable.
 *
 * Every one of those difficulties comes from MIGRATING EXISTING STATE. None of
 * them exists when there is no state to migrate.
 *
 * So this command does the one thing that is genuinely simple, and refuses
 * everything else. It asserts, against the live database and the filesystem:
 *
 *     candidates      0 rows
 *     resumes         0 rows
 *     uploads/        0 files
 *
 * and stops if any of those is not true. It does not attempt re-encryption,
 * because with nothing to re-encrypt, attempting it is how you get a half-migrated
 * database.
 *
 * ===========================================================================
 *  WHAT IT STILL HAS TO HANDLE, because "empty" is not "nothing"
 * ===========================================================================
 * Four pieces of state are keyed to the master key and survive an empty database:
 *
 *   1. THE AUDIT LOG. Every entry's row MAC and chain hash is an HMAC under the
 *      old key. They cannot be re-signed under the new one and remain evidence -
 *      re-signing history with a new key is indistinguishable from forging it. The
 *      log is therefore RESET to genesis, and the old log survives in the
 *      pre-wipe SQL snapshot, readable with the old key.
 *
 *   2. AUTHORIZED_USERS. HMAC-SHA256 of each permitted address under the
 *      allowlist sub-key. Left alone, nobody could ever sign in again - the
 *      hashes would stop matching and the failure would look like "wrong
 *      address", with nothing in the log to explain it. Regenerated here from
 *      addresses supplied explicitly.
 *
 *   3. SESSION_EPOCH. Existing session cookies are signed under the old session
 *      sub-key and would simply stop verifying. Bumped anyway, so the invalidation
 *      is deliberate and recorded rather than incidental.
 *
 *   4. logs/audit-head.json. Signed under the old audit-chain key. Deleted, or
 *      the next verification would report a forged head - a false alarm on the
 *      first run after a legitimate rotation.
 *
 * ===========================================================================
 *  WHAT ROTATION DOES NOT UNDO
 * ===========================================================================
 * Anything already sealed with the OLD key stays sealed with it. That includes
 * every backups/*.cvbak archive and the pre-wipe mysqldump. Rotating does not
 * corrupt them; it means the new key will not open them. The old key is printed
 * once, before anything changes, precisely so it can be kept for those.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const cryptoModule = require('../src/crypto');
const { loadAdminCredentials } = require('./lib/admin-db');

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

const ENV_PATH = path.join(config.projectRoot, '.env');
const HEAD_FILE = path.join(config.projectRoot, 'logs', 'audit-head.json');

function fail(message, hints = []) {
  console.error(`\n  ${red('REFUSED')}  ${message}\n`);
  for (const h of hints) console.error(`  - ${h}`);
  console.error('');
  process.exit(1);
}

/**
 * Replace one KEY=value line in .env, preserving every comment and every other
 * line exactly.
 *
 * Line-based editing rather than parse-and-rewrite, because .env here is mostly
 * documentation - several hundred lines of comments explaining what each setting
 * does. Reserialising from a parsed object would throw all of that away, and the
 * comments are the part a person actually reads six months later.
 */
function replaceEnvLine(text, key, value) {
  const pattern = new RegExp(`^${key}=.*$`, 'm');
  if (!pattern.test(text)) {
    throw new Error(`.env has no ${key}= line to replace.`);
  }
  return text.replace(pattern, `${key}=${value}`);
}

(async () => {
  const args = process.argv.slice(2);
  const checkOnly = args.includes('--check') || !args.includes('--confirm');

  /* Addresses to re-authorise. Defaults to TEST_ALLOWED_EMAIL, which is the one
   * address this project already records in .env for the test suites - so the
   * common case needs no argument and cannot silently lock the owner out. */
  const explicit = args.filter((a) => a.includes('@'));
  const addresses = explicit.length
    ? explicit
    : [config.test && config.test.allowedEmail].filter(Boolean);

  console.log(`\n${bold('Master-key rotation (empty-database path)')}\n`);

  const admin = loadAdminCredentials();
  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    database: config.db.database,
  });

  try {
    /* --- PRECONDITIONS. Every one of these must hold. ------------------- */
    const counts = {};
    for (const table of ['candidates', 'resumes', 'audit_log']) {
      const [[row]] = await conn.query(`SELECT COUNT(*) n FROM \`${table}\``);
      counts[table] = Number(row.n);
    }

    let uploadCount = 0;
    try {
      const names = await fsp.readdir(config.upload.dir);
      for (const name of names) {
        if ((await fsp.stat(path.join(config.upload.dir, name))).isFile()) uploadCount += 1;
      }
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }

    console.log('  preconditions:');
    const checks = [
      ['candidates', counts.candidates === 0, `${counts.candidates} row(s)`],
      ['resumes', counts.resumes === 0, `${counts.resumes} row(s)`],
      ['uploads/', uploadCount === 0, `${uploadCount} file(s)`],
      ['addresses to re-authorise', addresses.length > 0, `${addresses.length} supplied`],
    ];
    for (const [label, ok, detail] of checks) {
      console.log(`    ${ok ? green('ok  ') : red('NO  ')} ${label.padEnd(26)} ${dim(detail)}`);
    }

    const blocked = checks.filter(([, ok]) => !ok);
    if (blocked.length) {
      fail(
        'The preconditions for a safe empty-database rotation are not met.',
        [
          'This command deliberately refuses to migrate existing data. Rotating with',
          '  rows or files present would leave them encrypted under a key that no',
          '  longer exists in .env - unrecoverable, and quiet about it.',
          'Empty the data first, or wait for the comprehensive offline migrator that',
          '  scripts/rotate-key.js describes.',
          addresses.length === 0
            ? 'No address to re-authorise. Pass one: npm run key:rotate-empty -- --confirm you@example.com'
            : null,
        ].filter(Boolean)
      );
    }

    console.log(`\n  audit log: ${counts.audit_log} entr(y/ies) will be RESET to genesis.`);
    console.log(
      `  ${dim('Their MACs are HMACs under the old key. Re-signing history with a new key')}\n` +
        `  ${dim('is indistinguishable from forging it, so the log restarts instead. The old')}\n` +
        `  ${dim('entries remain in backups/pre-wipe-*.sql, readable with the old key.')}`
    );

    /* --- THE OLD KEY, printed BEFORE anything changes. ------------------ */
    const currentEnv = fs.readFileSync(ENV_PATH, 'utf8');
    const oldKeyMatch = /^ENCRYPTION_KEY=(.+)$/m.exec(currentEnv);
    if (!oldKeyMatch) fail('.env has no ENCRYPTION_KEY line.');
    const oldKey = oldKeyMatch[1].trim().replace(/^['"]|['"]$/g, '');

    if (checkOnly) {
      console.log(`\n  ${yellow('CHECK ONLY - nothing changed.')}`);
      console.log(`  Run it for real with:  npm run key:rotate-empty -- --confirm\n`);
      return;
    }

    console.log(`\n${bold('  THE OLD KEY - SAVE THIS BEFORE CONTINUING')}\n`);
    console.log(`    ${oldKey}\n`);
    console.log(`  ${yellow('Everything already sealed with it stays sealed with it:')}`);
    console.log(`    backups/pre-wipe-*.sql        ${dim('(the data just cleared, including real CVs)')}`);
    console.log(`    backups/*.cvbak              ${dim('(sealed with the old backup sub-key)')}`);
    console.log(`  ${dim('Put it in your password manager now. After this runs it is not recoverable')}`);
    console.log(`  ${dim('from anywhere in this project.')}\n`);

    /* --- NEW KEY AND DERIVED VALUES ------------------------------------- */
    const newKeyBuf = cryptoModule.generateMasterKey();
    const newKey = newKeyBuf.toString('hex');

    /* Build the new allowlist by deriving a key ring from the NEW key. The live
     * config object still holds the old ring, so the hashes must come from a
     * freshly derived one - using config.encryption.keys here would produce
     * hashes under the old key and lock everybody out. */
    const newRing = cryptoModule.createKeyRing(newKey);
    const newHashes = addresses.map((a) => cryptoModule.allowlistHash(newRing, a));

    const newEpoch = Number(config.session.epoch) + 1;

    /* --- RESET THE AUDIT CHAIN, in one transaction --------------------- */
    await conn.beginTransaction();
    try {
      await conn.query('DELETE FROM audit_log');
      /* head_mac back to the empty string, which is the documented unwritten
       * genesis state src/audit.js exempts. A MAC cannot be written here: the new
       * key is not in .env yet, and writing one under the old key would be a head
       * that fails to verify on the very next run. */
      await conn.query(
        `UPDATE audit_chain_head
            SET last_seq = 0,
                last_entry_hash = ?,
                head_mac = ''
          WHERE id = 1`,
        [cryptoModule.AUDIT_GENESIS_HASH]
      );
      await conn.commit();
    } catch (err) {
      await conn.rollback().catch(() => {});
      throw err;
    }
    console.log('  1. audit chain      reset to genesis');

    /* The stale signed head. Left in place it would verify as forged - a false
     * alarm on the first run after a legitimate rotation, which is exactly the
     * kind of thing that teaches people to ignore the alarm. */
    await fsp.rm(HEAD_FILE, { force: true });
    console.log('  2. logs/audit-head.json  removed (was signed with the old key)');

    /* --- REWRITE .env --------------------------------------------------
     *
     * Written back to the SAME path with writeFileSync, which truncates in place
     * rather than creating a new file. That matters on this machine: .env has a
     * hardened ACL (this account and SYSTEM only), and creating a replacement file
     * would inherit the directory's permissions instead - silently undoing the
     * lockdown as a side effect of rotating a key. */
    let updated = currentEnv;
    updated = replaceEnvLine(updated, 'ENCRYPTION_KEY', newKey);
    updated = replaceEnvLine(updated, 'AUTHORIZED_USERS', newHashes.join(','));
    updated = replaceEnvLine(updated, 'SESSION_EPOCH', String(newEpoch));
    fs.writeFileSync(ENV_PATH, updated, 'utf8');

    console.log('  3. ENCRYPTION_KEY   replaced');
    console.log(`  4. AUTHORIZED_USERS regenerated for ${newHashes.length} address(es)`);
    console.log(`  5. SESSION_EPOCH    ${config.session.epoch} -> ${newEpoch}  ${dim('(every existing session invalidated)')}`);

    console.log(`\n  ${green('ROTATED.')}`);
    console.log(`\n  ${bold('Next:')}`);
    console.log('    1. Restart the server - it still holds the old key in memory.');
    console.log('    2. npm run audit:verify      confirms the fresh chain is valid');
    console.log('    3. Sign in again             confirms the new allowlist hash matches');
    console.log(`\n  ${dim('Outstanding login codes are gone too - they lived in memory only.')}\n`);
  } finally {
    await conn.end();
  }
})().catch((err) => {
  fail(`${err.code || 'Error'}: ${err.message}`);
});
