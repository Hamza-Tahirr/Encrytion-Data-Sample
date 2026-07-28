#!/usr/bin/env node
/**
 * Move the AES-256 master key out of .env and into two independent stores.
 *
 *     npm run keystore:init -- --check     report what would happen, change nothing
 *     npm run keystore:init -- --confirm   do it
 *
 * ===========================================================================
 *  WHAT THIS DOES
 * ===========================================================================
 *   1. Creates two schemas, each with one key_share row and its own MySQL account
 *      that can read nothing else anywhere on the server.
 *   2. Takes the EXISTING key from .env - it does not invent a new one - splits it
 *      with XOR, seals each share with AES-256-GCM, and crosses the wrapping-key
 *      shares between the two stores. See src/keystore.js for why.
 *   3. Reads both shares back over the two restricted accounts and proves the
 *      reconstruction equals the original key, BEFORE touching .env.
 *   4. Only then removes ENCRYPTION_KEY from .env and writes the two sets of
 *      connection settings in its place.
 *
 * ===========================================================================
 *  WHY IT REUSES THE EXISTING KEY RATHER THAN GENERATING A NEW ONE
 * ===========================================================================
 * Generating a new key here would be one line shorter and would quietly break two
 * things that are keyed to the current one: every AUTHORIZED_USERS hash, and every
 * encrypted row and file that already exists. The first locks everybody out of the
 * login; the second is unrecoverable.
 *
 * So this is a MOVE, not a rotation. The key does not change - only where it lives.
 * That also means it is safe to run when the database is not empty, which
 * `npm run key:rotate-empty` deliberately is not.
 *
 * ===========================================================================
 *  ORDER OF OPERATIONS, AND WHY IT IS THIS ORDER
 * ===========================================================================
 * .env is edited LAST, after a full round trip has been proven through the real
 * restricted accounts. Written any earlier, a failure between "removed the key from
 * .env" and "the stores work" would leave the key existing nowhere at all - and
 * every encrypted row permanently unreadable. There is no undo for that, so the
 * ordering is the safety mechanism.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const mysql = require('mysql2/promise');

/* Deliberately NOT src/config.js. Once the key lives in the split store, config.js
 * can only be loaded by a process the launcher has already handed the key to - and
 * this script is what puts the key there in the first place. See
 * scripts/lib/keystore-settings.js. */
const { loadKeystoreSettings } = require('./lib/keystore-settings');
const keystore = require('../src/keystore');
const { loadAdminCredentials } = require('./lib/admin-db');

const settingsFile = loadKeystoreSettings();
const config = {
  projectRoot: settingsFile.projectRoot,
  keystoreHints: {
    SHARE_A: settingsFile.hints.a,
    SHARE_B: settingsFile.hints.b,
  },
};

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

const ENV_PATH = path.join(config.projectRoot, '.env');

/* The two stores. Host and port come from .env when already set, so pointing these
 * at Docker containers later is a configuration change and nothing more. */
const STORES = [
  {
    key: 'A',
    schema: 'cv_keyshare_a',
    user: 'cv_share_a',
    sqlFile: '10_keyshare_a.sql',
    envPrefix: 'SHARE_A',
  },
  {
    key: 'B',
    schema: 'cv_keyshare_b',
    user: 'cv_share_b',
    sqlFile: '11_keyshare_b.sql',
    envPrefix: 'SHARE_B',
  },
];

function fail(message, hints = []) {
  console.error(`\n  ${red('FAILED')}  ${message}\n`);
  for (const h of hints) console.error(`  - ${h}`);
  console.error('');
  process.exit(1);
}

/**
 * A password from a restricted alphabet, for the same reason as db:app-user:
 * this value must survive a .env line and a MySQL string literal, so '#', quotes,
 * backslashes and spaces are removed as possibilities rather than handled.
 */
function generatePassword() {
  return crypto.randomBytes(32).toString('base64url');
}

/** Replace or append a KEY=value line, preserving every comment in the file. */
function setEnvLine(text, key, value) {
  const pattern = new RegExp(`^${key}=.*$`, 'm');
  if (pattern.test(text)) return text.replace(pattern, `${key}=${value}`);
  return text.replace(/\n*$/, '\n') + `${key}=${value}\n`;
}

/** Split an SQL file into statements, ignoring comment-only lines. */
function splitStatements(sql) {
  return sql
    .split(/;\s*(?:\r?\n|$)/)
    .map((s) =>
      s
        .split(/\r?\n/)
        .filter((line) => !/^\s*--/.test(line))
        .join('\n')
        .trim()
    )
    .filter((s) => s.length > 0);
}

(async () => {
  const args = process.argv.slice(2);
  const confirm = args.includes('--confirm');

  console.log(`\n${bold('Move the master key into two independent stores')}\n`);

  /* --- the key being moved -------------------------------------------- */
  const envText = fs.readFileSync(ENV_PATH, 'utf8');
  const match = /^ENCRYPTION_KEY=(.+)$/m.exec(envText);

  if (!match) {
    fail('.env has no ENCRYPTION_KEY line, so there is no key to move.', [
      'If the key is already in the two stores, this has been run before - nothing to do.',
      'If you need a brand-new key on an empty database: npm run key:rotate-empty -- --confirm',
    ]);
  }

  const masterKey = Buffer.from(
    match[1].trim().replace(/^['"]|['"]$/g, ''),
    'hex'
  );
  if (masterKey.length !== keystore.KEY_BYTES) {
    fail(`ENCRYPTION_KEY decoded to ${masterKey.length} bytes; ${keystore.KEY_BYTES} expected.`);
  }

  console.log(`  master key   : ${masterKey.length} bytes, read from .env ${dim('(not printed)')}`);
  console.log(`  key check    : ${keystore.keyCheckValue(masterKey).slice(0, 16)}...`);
  console.log(`  scheme       : XOR split, each share sealed with ${keystore.WRAP_ALGORITHM}`);
  console.log(`                 wrapping key ALSO split, and crossed between the stores`);
  console.log('');

  const admin = loadAdminCredentials();
  console.log(`  admin account: ${admin.user}`);
  for (const store of STORES) {
    const host = config.keystoreHints[store.envPrefix].host;
    const port = config.keystoreHints[store.envPrefix].port;
    console.log(
      `  store ${store.key}      : ${store.schema} on ${host}:${port}  ` +
        `${dim(`(account ${store.user})`)}`
    );
  }

  if (!confirm) {
    console.log(`\n  ${yellow('CHECK ONLY - nothing changed.')}`);
    console.log(`  Run it for real with:  npm run keystore:init -- --confirm\n`);
    return;
  }

  console.log('');

  /* --- generate everything BEFORE writing anything -------------------- */
  const { rows, keyCheck } = keystore.generateShares(masterKey);

  const passwords = {};
  const connections = {};

  for (const store of STORES) {
    const hint = config.keystoreHints[store.envPrefix];
    const conn = await mysql.createConnection({
      host: hint.host,
      port: hint.port,
      user: admin.user,
      password: admin.password,
      multipleStatements: false,
      connectTimeout: 10_000,
    });
    connections[store.key] = conn;

    /* 1. schema + table, from the same .sql file a Docker container would run. One
     *    source of truth for the shape, whichever way it is provisioned. */
    const sqlPath = path.join(config.projectRoot, 'db', store.sqlFile);
    for (const statement of splitStatements(fs.readFileSync(sqlPath, 'utf8'))) {
      await conn.query(statement);
    }
    console.log(`  ${bold(store.key)}  schema and table  ${green('ready')}  ${dim(store.sqlFile)}`);

    /* 2. the dedicated account. SELECT on ONE TABLE in ONE schema, and nothing
     *    else anywhere on the server - not even the application's own data.
     *
     *    No INSERT and no UPDATE: the share is written once, by this script, using
     *    the admin account. The running application only ever reads it, so write
     *    privilege would be capability it never uses. */
    passwords[store.key] = generatePassword();
    const acct = `${conn.escape(store.user)}@${conn.escape('%')}`;
    await conn.query(`CREATE USER IF NOT EXISTS ${acct} IDENTIFIED BY ${conn.escape(passwords[store.key])}`);
    await conn.query(`ALTER USER ${acct} IDENTIFIED BY ${conn.escape(passwords[store.key])}`);
    try {
      await conn.query(`REVOKE ALL PRIVILEGES, GRANT OPTION FROM ${acct}`);
    } catch (err) {
      if (err.errno !== 1141 && err.errno !== 1147) throw err;
    }
    await conn.query(`GRANT SELECT ON \`${store.schema}\`.\`key_share\` TO ${acct}`);
    console.log(`  ${bold(store.key)}  account ${store.user.padEnd(12)} ${green('SELECT only')} on ${store.schema}.key_share`);

    /* 3. the share itself. REPLACE so re-running is idempotent - the singleton
     *    CHECK constraint means there is only ever one row to replace. */
    const row = rows[store.key];
    await conn.query(
      `REPLACE INTO \`${store.schema}\`.\`key_share\`
         (id, label, format_version, master_share_ct, master_share_iv,
          master_share_tag, kek_share, key_check)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.label,
        row.formatVersion,
        row.masterShareCt,
        row.masterShareIv,
        row.masterShareTag,
        row.kekShare,
        row.keyCheck,
      ]
    );
    console.log(`  ${bold(store.key)}  share stored      ${green('ok')}  ${dim(`${row.masterShareCt.length}-byte ciphertext + 32-byte crossed KEK share`)}`);
    console.log('');
  }

  /* --- PROVE THE ROUND TRIP, through the RESTRICTED accounts ----------
   *
   * Not through the admin connection that just wrote the rows. The question being
   * answered is "can the application, with the credentials it will actually hold,
   * rebuild the key" - and only the restricted accounts answer that. Verifying with
   * the admin account would prove the data is there while leaving a missing GRANT
   * to be discovered at the next restart. */
  console.log(`  ${bold('verifying through the two restricted accounts')}`);

  const settings = {};
  for (const store of STORES) {
    const hint = config.keystoreHints[store.envPrefix];
    settings[store.key === 'A' ? 'a' : 'b'] = {
      host: hint.host,
      port: hint.port,
      user: store.user,
      password: passwords[store.key],
      database: store.schema,
    };
  }

  let rebuilt;
  try {
    rebuilt = await keystore.loadMasterKey(settings);
  } catch (err) {
    fail(`The round trip failed, so .env was NOT changed: ${err.message}`, [
      'The key is still in .env and nothing has been lost.',
      'The two stores may be half-provisioned; running this again is safe.',
    ]);
  }

  if (!crypto.timingSafeEqual(rebuilt, masterKey)) {
    fail('The reconstructed key does not equal the original. .env was NOT changed.');
  }
  console.log(`  ${green('VERIFIED')} - both stores read back and the key reconstructs exactly.`);

  /* Prove the negative too: one store alone must be useless. This is the actual
   * security claim, so it is asserted rather than assumed. */
  for (const only of ['a', 'b']) {
    const other = only === 'a' ? 'b' : 'a';
    try {
      const row = await keystore.readShare(settings[only], only.toUpperCase());
      keystore.reconstruct(only === 'a' ? row : null, only === 'a' ? null : row);
      fail(`Store ${only.toUpperCase()} alone reconstructed a key. The split is not working.`);
    } catch (err) {
      if (/must be readable/.test(err.message)) {
        console.log(
          `  ${green('CONFIRMED')} - store ${only.toUpperCase()} alone cannot rebuild the key ` +
            `${dim(`(needs ${other.toUpperCase()})`)}`
        );
      } else {
        throw err;
      }
    }
  }

  /* Also confirm each restricted account really is confined. */
  for (const store of STORES) {
    const other = STORES.find((s) => s.key !== store.key);
    const s = settings[store.key === 'A' ? 'a' : 'b'];
    const probe = await mysql.createConnection({
      host: s.host, port: s.port, user: s.user, password: s.password, database: s.database,
    });
    try {
      await probe.query(`SELECT 1 FROM \`${other.schema}\`.\`key_share\` LIMIT 1`);
      fail(`Account ${store.user} can read ${other.schema}. The accounts are not confined.`);
    } catch (err) {
      if (err.errno === 1142 || err.errno === 1044 || err.errno === 1045 || err.errno === 1146) {
        console.log(`  ${green('CONFIRMED')} - ${store.user.padEnd(12)} cannot read ${other.schema}`);
      } else {
        throw err;
      }
    } finally {
      await probe.end().catch(() => {});
    }
  }

  rebuilt.fill(0);

  /* --- .env LAST ------------------------------------------------------
   *
   * writeFileSync to the same path, which truncates in place. Creating a
   * replacement file would inherit the directory's permissions and silently undo
   * the hardened ACL on .env as a side effect of moving a key out of it. */
  let updated = envText;

  updated = updated.replace(
    /^ENCRYPTION_KEY=.*$/m,
    [
      '# ENCRYPTION_KEY IS DELIBERATELY ABSENT.',
      '#',
      '# The AES-256 master key is no longer stored anywhere. It is reconstructed at',
      '# startup from two independent databases and exists only in process memory:',
      '#',
      '#   store A   cv_keyshare_a.key_share   XOR share of the key, sealed with',
      '#                                       AES-256-GCM, plus the WRONG half of',
      '#                                       the wrapping key',
      '#   store B   cv_keyshare_b.key_share   the mirror image',
      '#',
      '# Neither store alone yields anything: each holds a ciphertext together with',
      '# the half of the wrapping key that cannot open it. See src/keystore.js.',
      '#',
      '# The credentials below can FETCH the key. They are not the key. Anyone who',
      '# obtains this file and can reach BOTH databases can still rebuild it - that',
      '# is the honest limit of an application that must start unattended.',
      '#',
      '# Re-provision (safe to re-run):  npm run keystore:init -- --confirm',
    ].join('\n')
  );

  for (const store of STORES) {
    const hint = config.keystoreHints[store.envPrefix];
    updated = setEnvLine(updated, `${store.envPrefix}_HOST`, hint.host);
    updated = setEnvLine(updated, `${store.envPrefix}_PORT`, String(hint.port));
    updated = setEnvLine(updated, `${store.envPrefix}_DATABASE`, store.schema);
    updated = setEnvLine(updated, `${store.envPrefix}_USER`, store.user);
    updated = setEnvLine(updated, `${store.envPrefix}_PASSWORD`, passwords[store.key]);
  }

  fs.writeFileSync(ENV_PATH, updated, 'utf8');
  console.log(`\n  ${green('.env updated')} - ENCRYPTION_KEY removed, SHARE_A_* and SHARE_B_* written.`);

  for (const conn of Object.values(connections)) await conn.end().catch(() => {});

  console.log(`\n  ${bold('Next')}`);
  console.log('    1. Restart the server. It will rebuild the key from both stores at startup');
  console.log('       and refuse to start if either one is unreachable.');
  console.log('    2. npm run keystore:check     re-verifies without changing anything');
  console.log('');
  console.log(`  ${yellow('BACK UP BOTH STORES.')} There is no degraded mode: losing either share`);
  console.log(`  loses the key completely, and with it every encrypted row and CV.`);
  console.log(`  ${dim(`key check ${keyCheck.slice(0, 16)}... - both stores must always show this same value`)}`);
  console.log('');
})().catch((err) => {
  fail(`${err.code || 'Error'}: ${err.message}`);
});
