#!/usr/bin/env node
/**
 * Move the two key shares to two DIFFERENT servers, without changing the key.
 *
 *   node scripts/keystore-relocate.js --a 127.0.0.1:3308 --b 127.0.0.1:3309 \
 *        --admin-a-pwfile D:/keyshare-servers/a/root-password.txt \
 *        --admin-b-pwfile D:/keyshare-servers/b/root-password.txt
 *
 * Add --confirm to actually do it. Without it this is a read-only report.
 *
 * ===========================================================================
 *  WHY THIS SCRIPT HAD TO EXIST
 * ===========================================================================
 * scripts/keystore-init.js cannot do this. It reads ENCRYPTION_KEY from .env and
 * splits it - but .env no longer HAS an ENCRYPTION_KEY line, because keystore:init
 * already ran and deliberately removed it. There is nothing left in .env to split.
 *
 * So the key now exists only as two rows on one server, and the job here is
 * different from the job keystore:init did: read those two rows, rebuild the key in
 * memory, and lay it down again as a fresh pair on two separate servers.
 *
 * ===========================================================================
 *  RE-SPLIT, NOT ROW-COPY - and the reason is not what it looks like
 * ===========================================================================
 * The obvious approach is to copy the six binary columns across verbatim. That
 * would work, and it is one query. It is rejected here for a specific reason:
 *
 * A byte-for-byte copy leaves FOUR live copies of the same generation - the two
 * original rows and the two new ones - all opening the same key with the same
 * wrapping key. The old server is meant to stay intact as the rollback path, so
 * those old rows are not going away. That means the wrapping key W and both master
 * shares mA/mB would each exist in two places, and compromising ONE old row plus
 * ONE new row from the other store would rebuild the key - even though those two
 * rows live on different servers and were never supposed to combine.
 *
 * Re-splitting generates a fresh W, fresh mA, fresh mB. The new pair is
 * self-consistent and the old pair is self-consistent, and a row from one
 * generation is useless against a row from the other. The `key_check` value is the
 * same in both generations - because it is keyed by the MASTER key, which does not
 * change - so `npm run keystore:check` still proves both pairs describe the same
 * key. That is exactly the property wanted: same key, two independent packagings.
 *
 * The cost is that this script must be able to WRITE the new stores, which a
 * row-copy would also need. No extra authority is required for the safer choice.
 *
 * ===========================================================================
 *  ORDER OF OPERATIONS IS THE SAFETY MECHANISM
 * ===========================================================================
 *   1. read the current pair, rebuild the key, prove it is right
 *   2. prove the targets are NOT the servers we just read from
 *   3. provision the targets, write the new shares
 *   4. prove the NEW pair rebuilds the SAME key, through the RESTRICTED accounts
 *   5. prove each new store alone is useless, and each new account is confined
 *   6. only now touch .env - and in two separate writes, the additive one first
 *   7. re-read .env and prove it says what we meant it to say
 *
 * Nothing is ever written to the current servers. No row is dropped anywhere. A
 * failure at any step before 6 leaves the running configuration completely intact,
 * and a failure during 6 leaves a rollback record that was already fsync'd and
 * verified before the destructive write began.
 *
 * ===========================================================================
 *  WHAT THIS DOES NOT DO
 * ===========================================================================
 * It does not delete the old stores. It never will - that is a human decision made
 * after the application has been seen to work, and the instructions are printed at
 * the end rather than executed.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const mysql = require('mysql2/promise');

/* Deliberately NOT src/config.js - it builds a key ring at module load, and the
 * key it would need is the thing this script is moving. See
 * scripts/lib/keystore-settings.js for the full reasoning. */
const { loadKeystoreSettings } = require('./lib/keystore-settings');
const keystore = require('../src/keystore');

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

const settingsFile = loadKeystoreSettings();
const PROJECT_ROOT = settingsFile.projectRoot;
const ENV_PATH = settingsFile.envPath;

/* Set once provisioning has begun, so the outer catch can tell the operator
 * whether anything was touched. Before this is true, "nothing has happened" is a
 * guarantee; after it, the honest statement is "the targets may be half built, the
 * old ones are fine". */
let provisioned = false;
let envWritten = false;

/**
 * The admin connections to the two targets, at module scope.
 *
 * Hoisted out of the main body specifically so that EVERY exit path can close
 * them. An open mysql2 connection holds a socket handle, which keeps Node's event
 * loop alive - so a script that has finished all its work and returned still hangs
 * forever if even one connection was left open. That is not a leak in the usual
 * sense of wasted memory; it is a command that never gives the terminal back, and
 * on the --check path it looked exactly like a hung database query.
 */
const adminConn = {};
async function closeAdminConnections() {
  await Promise.all(
    Object.values(adminConn).map((c) => (c ? c.end().catch(() => {}) : null))
  );
}

/* Held here so an exit handler can zero it on EVERY path, including the ones that
 * bypass a finally block. */
let masterKeyRef = null;
process.on('exit', () => {
  if (masterKeyRef) masterKeyRef.fill(0);
});

const STORES = [
  { key: 'A', lower: 'a', schema: 'cv_keyshare_a', user: 'cv_share_a', sqlFile: '10_keyshare_a.sql', envPrefix: 'SHARE_A' },
  { key: 'B', lower: 'b', schema: 'cv_keyshare_b', user: 'cv_share_b', sqlFile: '11_keyshare_b.sql', envPrefix: 'SHARE_B' },
];

/**
 * Report a fatal problem and stop.
 *
 * process.exitCode rather than process.exit(): when stderr is a pipe rather than a
 * terminal - `npm run ... | tee log`, or CI - Node's writes are asynchronous and
 * process.exit() truncates them. The one message the operator most needs is the
 * one saying whether anything was lost, so it must not be the one that gets eaten.
 */
class Fatal extends Error {}
function fail(message, hints = []) {
  const err = new Fatal(message);
  err.hints = hints;
  throw err;
}

/** Where things stand, for any error message that needs to say so. */
function stateHints() {
  if (envWritten) {
    return [
      '.env HAS been rewritten. Check it, and see the # ROLLBACK_* lines inside it.',
      'A copy of the original is at .env.pre-relocate.',
    ];
  }
  if (provisioned) {
    return [
      'The CURRENT stores are untouched and .env still points at them, so the',
      '  application keeps working exactly as before. Nothing has been lost.',
      'The TARGET servers may be half-provisioned. Re-running this command is safe.',
    ];
  }
  return ['Nothing was changed anywhere.'];
}

/**
 * Replace or append a KEY=value line, preserving every comment in the file.
 *
 * The replacement is a FUNCTION, not a string, and that is load-bearing.
 * String.prototype.replace interprets `$&`, `$\``, `$'` and `$1` inside a string
 * replacement, so a value containing `$&` would splice the matched line into
 * itself, and a value containing a backtick-dollar would inject a literal NEWLINE
 * and therefore forge an extra .env line. keystore-init.js gets away with the
 * string form because it only ever writes freshly generated base64url; this script
 * writes values that came from argv and from the existing .env, so it cannot.
 */
function setEnvLine(text, key, value) {
  const pattern = new RegExp(`^${key}=.*$`, 'm');
  if (pattern.test(text)) return text.replace(pattern, () => `${key}=${value}`);
  return text.replace(/\n*$/, '\n') + `${key}=${value}\n`;
}

/** A password from a restricted alphabet, for the same reason as keystore-init.js. */
function generatePassword() {
  return crypto.randomBytes(32).toString('base64url');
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

function parseEndpoint(value, flag) {
  const m = /^([A-Za-z0-9._-]+):(\d{1,5})$/.exec(String(value || ''));
  if (!m) {
    fail(
      `${flag} must look like host:port, for example 127.0.0.1:3308. Got "${value}".`,
      [
        'The host is restricted to letters, digits, dot, dash and underscore on',
        '  purpose - it ends up in a .env line, and characters like $ or a backtick',
        '  in that position can forge an additional line.',
      ]
    );
  }
  const port = Number(m[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail(`${flag} has an invalid port: ${m[2]}`);
  }
  return { host: m[1], port };
}

function readPasswordFile(file, flag) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (err) {
    fail(`${flag}: cannot read ${file} (${err.code || err.message}).`);
  }
  const value = raw.replace(/\r?\n$/, '');
  if (value === '') fail(`${flag}: ${file} is empty.`);
  return value;
}

function argOf(args, name) {
  const i = args.indexOf(name);
  if (i === -1) return null;
  const v = args[i + 1];
  if (v === undefined || v.startsWith('--')) fail(`${name} needs a value.`);
  return v;
}

/**
 * Write a file in place, durably, without replacing the inode.
 *
 * Three things matter here and none of them are the default:
 *
 *   * 'r+' and an explicit ftruncate AFTER the write, rather than 'w'. Opening
 *     with 'w' truncates as a SEPARATE syscall before the write, so a crash
 *     between the two leaves an empty .env - and .env is the only place the store
 *     passwords exist. Writing first and truncating after means a failure leaves a
 *     longer, still-parseable file.
 *   * fsync. Without it the bytes sit in the OS cache and a power loss loses them
 *     while the call has already returned success.
 *   * in place, never create-and-rename. .env has its inheritance broken and is
 *     granted only to SYSTEM and the owner; a replacement file would inherit the
 *     directory ACL instead and silently widen access to every secret in it.
 */
function writeInPlaceDurable(file, text) {
  const bytes = Buffer.from(text, 'utf8');
  let fd;
  try {
    fd = fs.openSync(file, 'r+');
    fs.writeSync(fd, bytes, 0, bytes.length, 0);
    fs.ftruncateSync(fd, bytes.length);
    fs.fsyncSync(fd);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        /* A write error is already the failure; do not mask it with a close error. */
      }
    }
  }
}

/** Read one scalar from a server, for identity checks. */
async function scalar(conn, sql) {
  const [rows] = await conn.query(sql);
  const row = rows[0];
  return row ? Object.values(row)[0] : null;
}

(async () => {
  const args = process.argv.slice(2);
  const confirm = args.includes('--confirm');

  console.log(`\n${bold('Relocate the two key shares to two separate servers')}\n`);

  /* --- refuse outright in states this script does not understand ------- */

  if (fs.existsSync(path.join(PROJECT_ROOT, '.env.vault'))) {
    fail('.env.vault exists, so the launcher reads the vault and ignores .env.', [
      'Every SHARE_* line this script would write would be silently unused, and',
      '  the report at the end would be wrong. The split store and the sealed vault',
      '  are mutually exclusive in this build: APP_KEY_ALLOWLIST in',
      '  scripts/lib/vault-envelope.js contains no SHARE_* names, so vault:seal',
      '  cannot carry them.',
    ]);
  }

  if (!settingsFile.configured) {
    fail('.env does not configure both key-share stores.', [
      'SHARE_A_USER and SHARE_B_USER must both be set - this script MOVES an',
      '  existing split store, it does not create one. For a first split, the',
      '  command is: npm run keystore:init -- --confirm',
    ]);
  }

  const targets = {
    A: parseEndpoint(argOf(args, '--a'), '--a'),
    B: parseEndpoint(argOf(args, '--b'), '--b'),
  };
  const admin = {
    A: {
      user: argOf(args, '--admin-a') || 'root',
      password: readPasswordFile(
        argOf(args, '--admin-a-pwfile') || fail('--admin-a-pwfile is required.'),
        '--admin-a-pwfile'
      ),
    },
    B: {
      user: argOf(args, '--admin-b') || 'root',
      password: readPasswordFile(
        argOf(args, '--admin-b-pwfile') || fail('--admin-b-pwfile is required.'),
        '--admin-b-pwfile'
      ),
    },
  };

  /* Separate credentials per target, and deliberately not one pair for both.
   * keystore-init.js uses a single admin account because both schemas were on one
   * server; the whole point of this move is that they are not, and "two separate
   * administrators" is half of what ADMIN-REQUESTS.md claims the arrangement buys.
   * A single credential that provisions both would delete that half. */
  if (admin.A.password === admin.B.password) {
    fail('The two target servers have the SAME admin password.', [
      'That is one credential that can read both shares, which is the entire key.',
      '  The two-server arrangement is only worth something if the two',
      '  administrators are genuinely separate. Give each server its own password',
      '  and re-run.',
    ]);
  }

  /* --- 1. the current pair -------------------------------------------- */

  const current = { a: settingsFile.a, b: settingsFile.b };
  console.log(`  ${bold('current')}`);
  for (const s of STORES) {
    const c = current[s.lower];
    console.log(`    store ${s.key}   ${c.database} on ${c.host}:${c.port}  ${dim(`(account ${c.user})`)}`);
  }
  console.log(`  ${bold('target')}`);
  for (const s of STORES) {
    console.log(`    store ${s.key}   ${s.schema} on ${targets[s.key].host}:${targets[s.key].port}  ${dim(`(admin ${admin[s.key].user})`)}`);
  }
  console.log('');

  /* The configured schema names must be the ones this script knows how to
   * provision. keystore-settings.js allows any name via SHARE_A_DATABASE, and this
   * script rewrites that line to the fixed name - so a mismatch would silently
   * repoint the application at a schema it never populated. */
  for (const s of STORES) {
    if (current[s.lower].database !== s.schema) {
      fail(
        `.env says ${s.envPrefix}_DATABASE=${current[s.lower].database}, but this script ` +
          `provisions "${s.schema}".`,
        [
          'It would rewrite that line to the fixed name and point the application at',
          '  a schema it never wrote a share into. Rename the schema or relocate by',
          '  hand.',
        ]
      );
    }
  }

  let masterKey;
  try {
    masterKey = await keystore.loadMasterKey(current);
  } catch (err) {
    fail(`The CURRENT stores could not produce the key, so there is nothing to move yet: ${err.message}`, [
      'Fix the current pair first:  npm run keystore:check',
    ]);
  }
  masterKeyRef = masterKey;
  const keyCheck = keystore.keyCheckValue(masterKey);
  console.log(`  ${green('ok')}    current pair rebuilds the key   ${dim(`key-check ${keyCheck.slice(0, 16)}...`)}`);

  /* --- 2. prove the targets are NOT the current servers ---------------- */

  /* server_uuid, compared unconditionally, is the only guard here that survives a
   * lying address. host:port string comparison does not: a hostname alias,
   * localhost vs 127.0.0.1, a port-forward, or a second published port on the same
   * server all defeat it while looking completely different. Reading @@server_uuid
   * needs only USAGE, which the confined share accounts already have. */
  const liveUuid = {};
  for (const s of STORES) {
    const c = current[s.lower];
    const conn = await mysql.createConnection({
      host: c.host, port: c.port, user: c.user, password: c.password,
      database: c.database, connectTimeout: 10_000,
    });
    try {
      liveUuid[s.key] = await scalar(conn, 'SELECT @@server_uuid');
    } finally {
      await conn.end().catch(() => {});
    }
  }

  const targetUuid = {};
  for (const s of STORES) {
    const t = targets[s.key];
    try {
      adminConn[s.key] = await mysql.createConnection({
        host: t.host, port: t.port, user: admin[s.key].user, password: admin[s.key].password,
        multipleStatements: false, connectTimeout: 10_000,
      });
    } catch (err) {
      fail(
        `Target ${s.key} at ${t.host}:${t.port} is unreachable or refused the admin ` +
          `credentials (${err.code || err.message}).`,
        stateHints()
      );
    }
    targetUuid[s.key] = await scalar(adminConn[s.key], 'SELECT @@server_uuid');
  }

  /* A falsy uuid must FAIL, not skip the check. A guard that short-circuits false
   * and then prints a green CONFIRMED is worse than no guard, because it tells the
   * operator something was proven when it was not. */
  for (const s of STORES) {
    if (!targetUuid[s.key]) fail(`Target ${s.key} did not report a server_uuid, so it cannot be proven distinct.`, stateHints());
    if (!liveUuid[s.key]) fail(`Current store ${s.key} did not report a server_uuid, so it cannot be proven distinct.`, stateHints());
  }
  for (const t of STORES) {
    for (const l of STORES) {
      if (targetUuid[t.key] === liveUuid[l.key]) {
        fail(
          `Target ${t.key} is the SAME MySQL instance as the current store ${l.key} ` +
            `(server_uuid ${targetUuid[t.key]}).`,
          [
            'Provisioning it would overwrite the live share row that the running',
            '  application depends on, and the old pair would stop being a rollback',
            '  path. Refused before writing anything.',
            ...stateHints(),
          ]
        );
      }
    }
  }
  if (targetUuid.A === targetUuid.B) {
    fail(
      `Both targets are the SAME MySQL instance (server_uuid ${targetUuid.A}).`,
      [
        'The entire point is two independent servers. One server holding both shares',
        '  is a single dump, a single backup and a single compromise away from the',
        '  whole key.',
        ...stateHints(),
      ]
    );
  }
  console.log(`  ${green('ok')}    targets are two distinct instances, neither of them a current one`);
  console.log(`        ${dim(`A ${targetUuid.A}`)}`);
  console.log(`        ${dim(`B ${targetUuid.B}`)}`);

  /* Refuse to clobber somebody else's key material. Not filtered by id: the whole
   * purpose of this guard is "another system's only key material", and a share
   * parked at a different id is exactly as fatal to lose. */
  for (const s of STORES) {
    let rows = null;
    try {
      const [r] = await adminConn[s.key].query(
        `SELECT label, key_check FROM \`${s.schema}\`.\`key_share\``
      );
      rows = r;
    } catch (err) {
      /* 1049 unknown database, 1146 no such table - both mean "nothing there yet",
       * which is the normal case for a fresh server. */
      if (err.errno !== 1049 && err.errno !== 1146) throw err;
    }
    if (rows && rows.length > 0) {
      const foreign = rows.filter((r) => r.key_check !== keyCheck);
      if (foreign.length > 0) {
        fail(
          `Target ${s.key} already holds ${foreign.length} key_share row(s) belonging to a ` +
            `DIFFERENT master key.`,
          [
            'Overwriting them would destroy another installation\'s only key material.',
            '  Point this at an empty server, or clear that server deliberately by hand.',
            ...stateHints(),
          ]
        );
      }
      console.log(`  ${dim(`note  target ${s.key} already holds ${rows.length} row(s) of THIS key - they will be replaced`)}`);
    }
  }

  if (!confirm) {
    await closeAdminConnections();
    console.log(`\n  ${yellow('CHECK ONLY - nothing was changed.')}`);
    console.log(`  Every precondition above passed. Run it for real by adding:  --confirm\n`);
    return 0;
  }

  /* --- 3. provision the targets --------------------------------------- */

  console.log('');
  const fresh = keystore.generateShares(masterKey);
  if (fresh.keyCheck !== keyCheck) {
    fail('Re-splitting produced a different key-check value. Refusing to write anything.', stateHints());
  }

  provisioned = true;
  const newPasswords = {};

  for (const s of STORES) {
    const conn = adminConn[s.key];

    const sqlPath = path.join(PROJECT_ROOT, 'db', s.sqlFile);
    for (const statement of splitStatements(fs.readFileSync(sqlPath, 'utf8'))) {
      await conn.query(statement);
    }
    console.log(`  ${bold(s.key)}  schema and table  ${green('ready')}  ${dim(s.sqlFile)}`);

    /* @'127.0.0.1', not @'localhost' and not @'%'.
     *
     * @'localhost' does not work: these servers run with skip-name-resolve, and on
     * this machine reverse DNS of 127.0.0.1 returns kubernetes.docker.internal
     * anyway, because Docker Desktop wrote that into the hosts file. @'%' would
     * work but grants more than is needed - the application connects over loopback
     * and nothing else ever should. */
    newPasswords[s.key] = generatePassword();
    const acct = `${conn.escape(s.user)}@${conn.escape('127.0.0.1')}`;
    await conn.query(`CREATE USER IF NOT EXISTS ${acct} IDENTIFIED BY ${conn.escape(newPasswords[s.key])}`);
    await conn.query(`ALTER USER ${acct} IDENTIFIED BY ${conn.escape(newPasswords[s.key])}`);
    try {
      await conn.query(`REVOKE ALL PRIVILEGES, GRANT OPTION FROM ${acct}`);
    } catch (err) {
      if (err.errno !== 1141 && err.errno !== 1147) throw err;
    }
    await conn.query(`GRANT SELECT ON \`${s.schema}\`.\`key_share\` TO ${acct}`);
    console.log(`  ${bold(s.key)}  account ${s.user.padEnd(12)} ${green('SELECT only')} on ${s.schema}.key_share`);

    const row = fresh.rows[s.key];
    await conn.query(
      `REPLACE INTO \`${s.schema}\`.\`key_share\`
         (id, label, format_version, master_share_ct, master_share_iv,
          master_share_tag, kek_share, key_check)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
      [row.label, row.formatVersion, row.masterShareCt, row.masterShareIv, row.masterShareTag, row.kekShare, row.keyCheck]
    );
    console.log(`  ${bold(s.key)}  share stored      ${green('ok')}  ${dim('fresh generation, same master key')}`);
    console.log('');
  }

  /* --- 4/5. prove the NEW pair, through the RESTRICTED accounts -------- */

  console.log(`  ${bold('verifying the new pair through its own restricted accounts')}`);
  const newSettings = {
    a: { host: targets.A.host, port: targets.A.port, user: STORES[0].user, password: newPasswords.A, database: STORES[0].schema },
    b: { host: targets.B.host, port: targets.B.port, user: STORES[1].user, password: newPasswords.B, database: STORES[1].schema },
  };

  let rebuilt;
  try {
    rebuilt = await keystore.loadMasterKey(newSettings);
  } catch (err) {
    fail(`The new pair does not rebuild the key, so .env was NOT touched: ${err.message}`, stateHints());
  }
  if (rebuilt.length !== masterKey.length || !crypto.timingSafeEqual(rebuilt, masterKey)) {
    rebuilt.fill(0);
    fail('The new pair rebuilds a DIFFERENT key. .env was NOT touched.', stateHints());
  }
  rebuilt.fill(0);
  console.log(`  ${green('ok')}    new pair rebuilds the SAME key   ${dim(`key-check ${keyCheck.slice(0, 16)}...`)}`);

  for (const only of ['a', 'b']) {
    try {
      const row = await keystore.readShare(newSettings[only], only.toUpperCase());
      keystore.reconstruct(only === 'a' ? row : null, only === 'a' ? null : row);
      fail(`New store ${only.toUpperCase()} ALONE reconstructed a key. The split is not working.`, stateHints());
    } catch (err) {
      if (err instanceof Fatal) throw err;
      if (!/must be readable/.test(err.message)) throw err;
      console.log(`  ${green('ok')}    new store ${only.toUpperCase()} alone cannot rebuild the key`);
    }
  }

  for (const s of STORES) {
    const other = STORES.find((x) => x.key !== s.key);
    const cfg = newSettings[s.lower];
    const probe = await mysql.createConnection({
      host: cfg.host, port: cfg.port, user: cfg.user, password: cfg.password, database: cfg.database,
    });
    try {
      await probe.query(`SELECT 1 FROM \`${other.schema}\`.\`key_share\` LIMIT 1`);
      fail(`Account ${s.user} can read ${other.schema}. The accounts are not confined.`, stateHints());
    } catch (err) {
      if (err instanceof Fatal) throw err;
      /* 1049 included: on a genuinely separate server the other schema does not
       * merely lie behind a missing GRANT, it does not exist. Absent is stronger
       * than forbidden. */
      if (![1142, 1044, 1045, 1049, 1146].includes(err.errno)) throw err;
      console.log(`  ${green('ok')}    ${s.user.padEnd(12)} cannot reach ${other.schema}`);
    } finally {
      await probe.end().catch(() => {});
    }
  }

  /* --- 6. .env, in TWO writes, additive one first ---------------------- */

  console.log('');

  /* Re-read, and REFUSE if it changed since this run began.
   *
   * The run has been holding values parsed from .env since before it contacted any
   * server. If something edited the file in between - another operator, a re-run of
   * keystore:init, a manual rotation - writing a merged copy back would silently
   * discard that edit, and the rollback record below would document a password
   * that is no longer the live one. */
  const envNow = fs.readFileSync(ENV_PATH, 'utf8');
  const liveNow = require('dotenv').parse(envNow);
  for (const s of STORES) {
    for (const suffix of ['HOST', 'PORT', 'DATABASE', 'USER', 'PASSWORD']) {
      const name = `${s.envPrefix}_${suffix}`;
      const before = String(settingsFile.values[name] ?? '');
      const now = String(liveNow[name] ?? '');
      if (before !== now) {
        fail(`.env changed while this command was running: ${name} is no longer what it was.`, [
          'Refusing to write a merged copy that would discard that edit and record a',
          '  stale rollback password. Nothing was written to .env. Re-run.',
          ...stateHints(),
        ]);
      }
    }
  }

  /* A copy first. If both writes below somehow fail, this is the file that still
   * contains the working store passwords. */
  /* This file is a COMPLETE copy of .env, so it holds every password in it - the
   * two share accounts, the application database account, and SMTP. It must be
   * ignored by git, and that is now guaranteed by a default-deny `.env.*` rule
   * rather than by an enumeration that this filename happened not to match.
   *
   * Verified here rather than assumed. An earlier version of this line simply
   * asserted "(gitignored by the .env.* rules)" in its output, and that claim was
   * false - no such rule existed, and the file was fully committable. A comment
   * that states a protection which is not there is worse than no comment. */
  const backupPath = path.join(PROJECT_ROOT, '.env.pre-relocate');
  fs.writeFileSync(backupPath, envNow, { encoding: 'utf8', mode: 0o600 });

  let ignored = false;
  try {
    require('node:child_process').execFileSync('git', ['check-ignore', '-q', '.env.pre-relocate'], {
      cwd: PROJECT_ROOT,
      stdio: 'ignore',
    });
    ignored = true;
  } catch {
    /* Non-zero exit means "not ignored" - or that git is unavailable, which is
     * indistinguishable here and must be treated with the same suspicion. */
  }
  console.log(
    `  ${green('ok')}    .env copied to .env.pre-relocate ` +
      (ignored
        ? dim('(confirmed gitignored)')
        : red('(NOT gitignored - it holds every password in .env. Fix .gitignore or move it.)'))
  );

  /* WRITE 1 - PURELY ADDITIVE. Records where the shares are now, as comments, so
   * a rollback is possible even if write 2 tears. No live line is touched, so a
   * failure here changes nothing at all. */
  let stage1 = envNow;
  const prev = {};
  for (const s of STORES) {
    for (const suffix of ['HOST', 'PORT', 'DATABASE', 'USER', 'PASSWORD']) {
      const name = `${s.envPrefix}_${suffix}`;
      prev[name] = String(liveNow[name] ?? '');
      stage1 = setEnvLine(stage1, `# ROLLBACK_${name}`, prev[name]);
    }
  }
  writeInPlaceDurable(ENV_PATH, stage1);

  /* Prove write 1 landed before doing anything destructive. A '#'-prefixed key is
   * never parsed as a setting by dotenv, so these lines are inert to the
   * application - which is why they can be verified by string search rather than
   * by parsing. */
  const afterStage1 = fs.readFileSync(ENV_PATH, 'utf8');
  for (const [name, value] of Object.entries(prev)) {
    if (!afterStage1.includes(`# ROLLBACK_${name}=${value}\n`) && !afterStage1.includes(`# ROLLBACK_${name}=${value}\r\n`)) {
      fail(`The rollback record for ${name} did not land in .env.`, [
        'No live line has been modified yet, so the application is unaffected and',
        '  .env still points at the current stores.',
        ...stateHints(),
      ]);
    }
  }
  console.log(`  ${green('ok')}    rollback record written and verified ${dim('(10 inert # ROLLBACK_* lines)')}`);

  /* WRITE 2 - the destructive one. Only now are the live lines replaced. */
  let stage2 = afterStage1;
  for (const s of STORES) {
    stage2 = setEnvLine(stage2, `${s.envPrefix}_HOST`, targets[s.key].host);
    stage2 = setEnvLine(stage2, `${s.envPrefix}_PORT`, String(targets[s.key].port));
    stage2 = setEnvLine(stage2, `${s.envPrefix}_DATABASE`, s.schema);
    stage2 = setEnvLine(stage2, `${s.envPrefix}_USER`, s.user);
    stage2 = setEnvLine(stage2, `${s.envPrefix}_PASSWORD`, newPasswords[s.key]);
  }
  writeInPlaceDurable(ENV_PATH, stage2);
  envWritten = true;

  /* --- 7. prove .env says what we meant ------------------------------- */

  const finalValues = require('dotenv').parse(fs.readFileSync(ENV_PATH, 'utf8'));
  const expected = {};
  for (const s of STORES) {
    expected[`${s.envPrefix}_HOST`] = targets[s.key].host;
    expected[`${s.envPrefix}_PORT`] = String(targets[s.key].port);
    expected[`${s.envPrefix}_DATABASE`] = s.schema;
    expected[`${s.envPrefix}_USER`] = s.user;
    expected[`${s.envPrefix}_PASSWORD`] = newPasswords[s.key];
  }
  const wrong = Object.entries(expected).filter(([k, v]) => String(finalValues[k] ?? '') !== v);
  if (wrong.length > 0) {
    /* The one place where printing secrets is correct.
     *
     * At this moment the new passwords exist ONLY in this process's memory: the
     * ALTER USER already replaced whatever the target had, and .env did not record
     * them. If this process exits without printing them, both new stores become
     * unreachable forever. A password in the scrollback is recoverable; a key that
     * nothing can read is not. */
    console.error(`\n  ${red('.env DOES NOT MATCH WHAT WAS INTENDED')} - ${wrong.length} value(s) wrong.`);
    console.error(`  ${bold('RECORD THESE NOW, they exist nowhere else:')}`);
    for (const s of STORES) {
      console.error(`    ${s.envPrefix}_HOST=${targets[s.key].host}`);
      console.error(`    ${s.envPrefix}_PORT=${targets[s.key].port}`);
      console.error(`    ${s.envPrefix}_DATABASE=${s.schema}`);
      console.error(`    ${s.envPrefix}_USER=${s.user}`);
      console.error(`    ${s.envPrefix}_PASSWORD=${newPasswords[s.key]}`);
    }
    console.error(`\n  A copy of the ORIGINAL .env is at .env.pre-relocate.`);
    fail('.env verification failed after writing. See the values printed above.');
  }
  console.log(`  ${green('ok')}    .env re-read and every SHARE_* value confirmed`);

  await closeAdminConnections();

  /* --- what happens next ---------------------------------------------- */

  console.log(`\n  ${green(bold('DONE'))} - the two shares now live on two separate servers.\n`);
  console.log(`  ${bold('Verify, then restart')}`);
  console.log('    npm run keystore:check       re-checks, read-only, prints the endpoints');
  console.log('    npm start                    the launcher rebuilds the key from both\n');
  console.log(`  ${bold('If anything is wrong - full rollback, no data loss')}`);
  console.log('    The OLD stores were never written to and still hold a working pair.');
  console.log('    Restore .env from .env.pre-relocate, or copy the # ROLLBACK_* values');
  console.log('    inside .env back over their live lines. Then restart.\n');
  console.log(`  ${yellow(bold('BACK UP BOTH NEW SERVERS, SEPARATELY.'))}`);
  console.log('    There is no degraded mode. Losing either one loses the key completely,');
  console.log('    and with it every encrypted CV, every audit row and every login hash.');
  console.log(`    ${dim(`key check ${keyCheck.slice(0, 16)}... - both stores must always show this`)}`);
  console.log('');
  console.log(`  ${dim('The old stores are still there. Delete them only after the application')}`);
  console.log(`  ${dim('has been seen to work, and only deliberately.')}`);
  console.log('');
  return 0;
})()
  .then((code) => {
    process.exitCode = code || 0;
  })
  .catch(async (err) => {
    /* Close first, or a failure leaves the process hanging with the error already
     * printed - which reads as "it is still working" when it has in fact given up. */
    await closeAdminConnections();
    const hints = err instanceof Fatal ? err.hints || [] : stateHints();
    console.error(`\n  ${red('FAILED')}  ${err.message}\n`);
    for (const h of hints) console.error(`  - ${h}`);
    /* A non-Fatal error is a bug or an unhandled MySQL errno, and at the most
     * alarming moment in the run the operator needs to know it was not a
     * deliberate refusal. Print the stack for those, never for a Fatal. */
    if (!(err instanceof Fatal) && err.stack) console.error(`\n${dim(err.stack)}`);
    console.error('');
    process.exitCode = 1;
  });
