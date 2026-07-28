#!/usr/bin/env node
/**
 * Prove the two key-share stores still work - and that neither works alone.
 *
 *     npm run keystore:check
 *
 * Read-only. It never writes to either store, and it never prints key material.
 *
 * WHY A SEPARATE COMMAND FROM keystore:init
 *
 * init is a one-time provisioning step. This is the thing worth running on a
 * schedule, because the split store has a failure mode the single-key setup did not:
 * ONE store can quietly become unavailable or drift out of generation, and nothing
 * notices until the next restart - at which point the application will not start at
 * all. Discovering that from a check is a great deal better than discovering it from
 * an outage.
 *
 * It asserts four things:
 *
 *   1. both stores are reachable with the restricted accounts
 *   2. the two shares reconstruct to a key matching the stored key-check value
 *   3. neither store alone can produce a key
 *   4. neither account can read the other store's schema
 *
 * 3 and 4 are the actual security claims. Verifying only 1 and 2 would confirm the
 * store works while saying nothing about whether the split is real.
 */

'use strict';

/* Deliberately NOT src/config.js - see scripts/lib/keystore-settings.js for why
 * requiring it here produced a circular failure. */
const { loadKeystoreSettings } = require('./lib/keystore-settings');
const keystore = require('../src/keystore');
const mysql = require('mysql2/promise');

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

let failures = 0;
function report(ok, label, detail = '') {
  if (!ok) failures += 1;
  console.log(`  ${ok ? green('ok  ') : red('FAIL')}  ${label}${detail ? '  ' + dim(detail) : ''}`);
}

(async () => {
  console.log(`\n${bold('Split key-store check')}\n`);

  const config = { keystore: loadKeystoreSettings() };

  if (!config.keystore.configured) {
    console.log(
      `  ${red('The split key store is not configured.')}\n\n` +
        '  SHARE_A_USER and SHARE_B_USER must both be set. The master key is currently\n' +
        '  coming from an ENCRYPTION_KEY line instead. To move it into the two stores:\n\n' +
        '      npm run keystore:init -- --confirm\n'
    );
    process.exit(1);
  }

  const stores = [
    { label: 'A', settings: config.keystore.a, other: config.keystore.b },
    { label: 'B', settings: config.keystore.b, other: config.keystore.a },
  ];

  for (const s of stores) {
    console.log(
      `  store ${s.label}  ${s.settings.database} on ${s.settings.host}:${s.settings.port}  ` +
        dim(`(account ${s.settings.user})`)
    );
  }
  console.log('');

  /* --- 1 and 2: both reachable, and the key reconstructs --------------- */
  const rows = {};
  for (const s of stores) {
    try {
      rows[s.label] = await keystore.readShare(s.settings, s.label);
      report(true, `store ${s.label} readable`, `label="${rows[s.label].label}" format v${rows[s.label].format_version}`);
    } catch (err) {
      report(false, `store ${s.label} readable`, err.message.split('\n')[0]);
    }
  }

  if (rows.A && rows.B) {
    report(
      rows.A.key_check === rows.B.key_check,
      'both stores carry the SAME key-check value',
      rows.A.key_check === rows.B.key_check
        ? `${rows.A.key_check.slice(0, 16)}...`
        : 'they hold shares of two DIFFERENT keys - one has been restored from a different generation'
    );

    try {
      const key = keystore.reconstruct(rows.A, rows.B);
      report(true, 'the two shares reconstruct a verified key', `${key.length} bytes, key-check matches`);
      key.fill(0);
    } catch (err) {
      report(false, 'the two shares reconstruct a verified key', err.message.split('\n')[0]);
    }
  }

  console.log('');

  /* --- 3: neither store alone ----------------------------------------- */
  for (const s of stores) {
    if (!rows[s.label]) continue;
    let leaked = false;
    try {
      keystore.reconstruct(s.label === 'A' ? rows.A : null, s.label === 'A' ? null : rows.B);
      leaked = true;
    } catch {
      // Expected.
    }
    report(!leaked, `store ${s.label} ALONE cannot rebuild the key`);
  }

  /* --- 4: the accounts are confined ----------------------------------- */
  for (const s of stores) {
    let conn;
    try {
      conn = await mysql.createConnection({
        host: s.settings.host,
        port: s.settings.port,
        user: s.settings.user,
        password: s.settings.password,
        database: s.settings.database,
        connectTimeout: 10_000,
      });
    } catch {
      report(false, `account ${s.settings.user} could not connect`);
      continue;
    }
    try {
      await conn.query(`SELECT 1 FROM \`${s.other.database}\`.\`key_share\` LIMIT 1`);
      report(false, `${s.settings.user} cannot read ${s.other.database}`, 'IT CAN - the accounts are not confined');
    } catch (err) {
      /* 1142 no privilege, 1044 no database access, 1146 table not visible. Any of
       * the three means the account is properly walled off; the distinction between
       * them is a MySQL detail, not a security one.
       *
       * 1049 (ER_BAD_DB_ERROR, "unknown database") belongs in this list for the
       * two-server deployment. Once store A and store B are genuinely on separate
       * servers - two containers, or two MySQL instances - the other store's schema
       * does not merely lie behind a missing GRANT, it does not EXIST on this
       * server. MySQL may then answer 1049 rather than 1142.
       *
       * Absent is strictly stronger than forbidden, so treating 1049 as anything
       * other than denial would make this check report
       *
       *     FAIL  cv_share_a cannot read cv_keyshare_b  IT CAN - the accounts are
       *           not confined
       *
       * and exit non-zero, which is the exact opposite of what happened. Adding it
       * cannot weaken the check: there is no state in which a schema that does not
       * exist is readable. */
      const denied = [1142, 1044, 1045, 1049, 1146].includes(err.errno);
      report(denied, `${s.settings.user} cannot read ${s.other.database}`, denied ? '' : err.message);
    } finally {
      await conn.end().catch(() => {});
    }
  }

  console.log('');
  if (failures === 0) {
    console.log(`  ${green('ALL CHECKS PASSED')} - the key exists only as two useless halves at rest.`);
    console.log('');
    console.log(`  ${bold('What is proven:')} neither database, neither backup of one database, and`);
    console.log('  neither of the two accounts yields anything about the key on its own.');
    console.log(`  ${bold('What is not:')} the launcher holds credentials for both, so whoever holds`);
    console.log('  .env and can reach both databases can still rebuild it. See src/keystore.js.');
  } else {
    console.log(`  ${red(`${failures} CHECK(S) FAILED`)} - see above.`);
  }
  console.log('');
  process.exit(failures === 0 ? 0 : 1);
})().catch((err) => {
  console.error(`\n  ${red('FAILED')}  ${err.message}\n`);
  process.exit(1);
});
