#!/usr/bin/env node
/**
 * Verify or repair the restricted MySQL account used by the web server.
 *
 *   npm run db:app-user
 *   npm run db:app-user -- --check
 *   npm run db:app-user -- --apply
 *   npm run db:app-user -- --help
 *
 * Elevated credentials are loaded only by scripts/lib/admin-db.js. They never
 * enter src/config.js and therefore never enter the long-running web process.
 */

'use strict';

const mysql = require('mysql2/promise');

const { loadAdminCredentials } = require('./lib/admin-db');

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);

const APP_USER = 'cv_app';
const APP_HOST = 'localhost';

const GRANTS = Object.freeze([
  Object.freeze({
    table: 'candidates',
    privileges: Object.freeze(['SELECT', 'INSERT', 'UPDATE']),
    why: 'find/create candidates and refresh a returning candidate name',
  }),
  Object.freeze({
    table: 'resumes',
    privileges: Object.freeze(['SELECT', 'INSERT']),
    why: 'detect duplicates and append a newly received CV',
  }),
  Object.freeze({
    table: 'audit_log',
    privileges: Object.freeze(['SELECT', 'INSERT']),
    why: 'append-only history: no UPDATE and no DELETE',
  }),
  Object.freeze({
    table: 'audit_chain_head',
    privileges: Object.freeze(['SELECT', 'UPDATE']),
    why: 'lock and advance the one signed chain head',
  }),
  Object.freeze({
    table: 'v_candidate_submissions',
    privileges: Object.freeze(['SELECT']),
    why: 'read-only local reporting view',
  }),
]);

const HELP = `
${bold('Verify or repair the restricted cv_app MySQL account')}

  npm run db:app-user
      Read SHOW GRANTS and verify only. No CREATE, ALTER, REVOKE, GRANT, password
      rotation or vault write occurs.

  npm run db:app-user -- --check
      Same read-only verification, retained as an explicit compatibility alias.

  npm run db:app-user -- --apply
      Explicitly create/re-tighten cv_app using the DB_USER/DB_PASSWORD already
      present in the unlocked app vault. It resets every privilege and role,
      grants the exact table allowlist, verifies SHOW GRANTS, and proves a fresh
      cv_app login works. It never changes or reseals either vault.

  npm run db:app-user -- --help
      Print this text. No configuration, files or database are read.

The default remains deliberately read-only. --apply does not generate or rotate
the vault password: it makes MySQL converge on the password already sealed in the
app vault, so a partial run cannot make the vault point at an unknown password.
The operation is rerunnable if MySQL stops between statements.
`;

function parseArgs(argv) {
  const options = { help: false, apply: false };

  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--check') {
      if (options.apply) throw new Error('--check and --apply cannot be used together.');
    } else if (arg === '--apply') {
      if (argv.includes('--check')) {
        throw new Error('--check and --apply cannot be used together.');
      }
      options.apply = true;
    }
    else {
      throw new Error(
        `Unknown option "${arg}". Valid options are --help, --check and --apply.`
      );
    }
  }

  return options;
}

function normaliseScope(raw) {
  return raw.replace(/`((?:``|[^`])*)`/g, (_whole, name) => name.replace(/``/g, '`'));
}

function splitPrivileges(raw) {
  return raw.split(',').map((item) => item.trim().toUpperCase());
}

function grantLines(rows) {
  return rows.map((row) => String(Object.values(row)[0]));
}

function quoteIdentifier(value) {
  return `\`${String(value).replace(/`/g, '``')}\``;
}

/**
 * Parse one SHOW GRANTS line.
 *
 * Role/default-role lines deliberately return kind=role instead of disappearing.
 * Ignoring an unrecognised line is how an inherited role quietly turns an exact
 * privilege check into a false pass.
 */
function parseGrantLine(line) {
  const privilege = /^GRANT (.+?) ON (\S+) TO /i.exec(line);
  if (privilege) {
    return {
      kind: 'privilege',
      raw: line,
      scope: normaliseScope(privilege[2]),
      privileges: splitPrivileges(privilege[1]),
      grantOption: /\bWITH GRANT OPTION\b/i.test(line),
    };
  }

  if (/^(?:GRANT .* TO |SET DEFAULT ROLE )/i.test(line)) {
    return { kind: 'role', raw: line };
  }

  return { kind: 'unknown', raw: line };
}

function expectedScopes(database) {
  const expected = new Map([['*.*', new Set(['USAGE'])]]);
  for (const grant of GRANTS) {
    expected.set(`${database}.${grant.table}`, new Set(grant.privileges));
  }
  return expected;
}

function compareSets(actual, expected) {
  return {
    missing: [...expected].filter((value) => !actual.has(value)),
    extra: [...actual].filter((value) => !expected.has(value)),
  };
}

/**
 * Exact verification: every scope and every privilege must match.
 *
 * This intentionally does not use a "dangerous privileges" denylist. A denylist
 * misses the privilege its author forgot, and accepting cv_collector.* would let
 * UPDATE leak onto audit_log even if the flattened verb list looked harmless.
 */
function verifyExactGrants(rows, database) {
  const expected = expectedScopes(database);
  const actual = new Map();
  const problems = [];

  for (const parsed of grantLines(rows).map(parseGrantLine)) {
    if (parsed.kind === 'role') {
      problems.push('An assigned/default role remains; roles can add privileges indirectly.');
      continue;
    }
    if (parsed.kind === 'unknown') {
      problems.push('SHOW GRANTS returned an unrecognised line; refusing to ignore it.');
      continue;
    }
    if (parsed.grantOption) {
      problems.push(`GRANT OPTION is present on ${parsed.scope}.`);
    }
    if (!expected.has(parsed.scope)) {
      problems.push(`Unexpected scope ${parsed.scope}; wildcard and extra-object grants are forbidden.`);
      continue;
    }
    if (!actual.has(parsed.scope)) actual.set(parsed.scope, new Set());
    for (const privilege of parsed.privileges) {
      if (privilege.includes('(') || privilege === 'ALL' || privilege === 'ALL PRIVILEGES') {
        problems.push(`Unexpected non-exact privilege "${privilege}" on ${parsed.scope}.`);
      }
      actual.get(parsed.scope).add(privilege);
    }
  }

  for (const [scope, expectedPrivileges] of expected) {
    const actualPrivileges = actual.get(scope);
    if (!actualPrivileges) {
      problems.push(`Missing grant scope ${scope}.`);
      continue;
    }
    const difference = compareSets(actualPrivileges, expectedPrivileges);
    if (difference.missing.length) {
      problems.push(`Missing on ${scope}: ${difference.missing.join(', ')}.`);
    }
    if (difference.extra.length) {
      problems.push(`Extra on ${scope}: ${difference.extra.join(', ')}.`);
    }
  }

  return { ok: problems.length === 0, problems, expected };
}

async function showGrants(connection, account) {
  const [rows] = await connection.query(`SHOW GRANTS FOR ${account}`);
  return rows;
}

/**
 * REVOKE ALL PRIVILEGES does not necessarily revoke assigned roles. Read any role
 * grants first and remove them explicitly. The role expressions come from MySQL's
 * own SHOW GRANTS output, and are accepted only in its backtick-quoted account
 * syntax before being sent back.
 */
async function revokeRoles(connection, account) {
  const rows = await showGrants(connection, account);
  for (const line of grantLines(rows)) {
    if (/\sON\s/i.test(line)) continue;
    const match = /^GRANT (.+?) TO /i.exec(line);
    if (!match) continue;

    const roles = match[1].split(',').map((role) => role.trim());
    const safeRole = /^`(?:``|[^`])+`@`(?:``|[^`])+`$/;
    if (!roles.every((role) => safeRole.test(role))) {
      throw new Error('Refusing to construct a role REVOKE from unexpected SHOW GRANTS syntax.');
    }
    await connection.query(`REVOKE ${roles.join(', ')} FROM ${account}`);
  }
}

function printExpected(expected) {
  for (const [scope, privileges] of expected) {
    console.log(`     ${scope.padEnd(48)} ${green([...privileges].join(', '))}`);
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log(HELP);
    return;
  }

  /* Lazy by design: --help above neither opens a vault nor derives encryption keys. */
  const config = require('../src/config');
  const admin = loadAdminCredentials({
    purpose: options.apply
      ? 'Repairing the restricted account'
      : 'Checking the restricted account',
  });

  if (config.db.user !== APP_USER) {
    throw new Error(
      `The app vault must contain DB_USER=${APP_USER}; refusing to manage a different account.`
    );
  }

  console.log(`\n${bold(options.apply ? 'Repair restricted MySQL grants' : 'Check restricted MySQL grants')}`);
  console.log(`  server   : ${config.db.host}:${config.db.port}/${config.db.database}`);
  console.log(`  admin    : ${admin.user} (${admin.source})`);
  console.log(`  app      : ${APP_USER}@${APP_HOST}\n`);

  if (options.apply) {
    console.log(
      `  ${yellow('APPLY requested:')} MySQL will be made to match the already-unlocked app vault.`
    );
    console.log('  Neither vault will be written or resealed.\n');
  }

  let connection;
  let appConnection;
  try {
    connection = await mysql.createConnection({
      host: config.db.host,
      port: config.db.port,
      user: admin.user,
      password: admin.password,
      database: config.db.database,
      connectTimeout: 10_000,
    });

    const account = `${connection.escape(APP_USER)}@${connection.escape(APP_HOST)}`;

    if (options.apply) {
      console.log(`  ${bold('1.')} create the account if absent and set its existing vault password`);
      await connection.query(
        `CREATE USER IF NOT EXISTS ${account} IDENTIFIED BY ${connection.escape(config.db.password)}`
      );
      await connection.query(
        `ALTER USER ${account} IDENTIFIED BY ${connection.escape(config.db.password)}`
      );

      console.log(`  ${bold('2.')} remove every old privilege and assigned role`);
      try {
        await connection.query(`REVOKE ALL PRIVILEGES, GRANT OPTION FROM ${account}`);
      } catch (err) {
        if (err.errno !== 1141 && err.errno !== 1147) throw err;
      }
      await revokeRoles(connection, account);
      await connection.query(`SET DEFAULT ROLE NONE TO ${account}`);

      console.log(`  ${bold('3.')} grant the exact table-by-table allowlist`);
      for (const grant of GRANTS) {
        await connection.query(
          `GRANT ${grant.privileges.join(', ')} ON ` +
            `${quoteIdentifier(config.db.database)}.${quoteIdentifier(grant.table)} TO ${account}`
        );
      }
    }

    console.log(`\n  ${bold(options.apply ? '4. exact verification' : 'Verification')}`);
    const rows = await showGrants(connection, account);
    const verification = verifyExactGrants(rows, config.db.database);

    if (!verification.ok) {
      console.log(`     ${red('FAILED')} - the account is not exactly least-privilege:`);
      for (const problem of verification.problems) console.log(`       - ${problem}`);
      process.exitCode = 1;
      return;
    }

    printExpected(verification.expected);
    console.log(`\n     ${green('VERIFIED')} - no wildcard, extra scope, extra privilege or role.`);

    if (options.apply) {
      try {
        appConnection = await mysql.createConnection({
          host: config.db.host,
          port: config.db.port,
          user: config.db.user,
          password: config.db.password,
          database: config.db.database,
          connectTimeout: 10_000,
        });
      } catch (error) {
        if (error.code === 'ER_ACCESS_DENIED_ERROR') {
          throw new Error(
            'MySQL did not accept the cv_app credential already held in the app vault.'
          );
        }
        throw error;
      }
      const [identityRows] = await appConnection.query('SELECT CURRENT_USER() AS account');
      if (
        !Array.isArray(identityRows) ||
        identityRows.length !== 1 ||
        String(identityRows[0].account).toLowerCase() !== `${APP_USER}@${APP_HOST}`
      ) {
        throw new Error('The fresh application login did not resolve to cv_app@localhost.');
      }
      const appRows = await showGrants(appConnection, 'CURRENT_USER()');
      const appVerification = verifyExactGrants(appRows, config.db.database);
      if (!appVerification.ok) {
        throw new Error('The fresh application login did not receive the verified exact grants.');
      }
      console.log(
        `\n  ${green('APPLIED and login-tested.')} MySQL now matches the existing app vault.\n`
      );
    } else {
      console.log(`\n  ${green('Read-only check complete.')} Nothing was changed.\n`);
    }
  } catch (err) {
    if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      throw new Error(
        `MySQL refused the administrator "${admin.user}". Check the encrypted admin vault.`
      );
    }
    if (err.code === 'ECONNREFUSED') {
      throw new Error(`Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
    }
    throw err;
  } finally {
    if (appConnection) await appConnection.end().catch(() => {});
    if (connection) await connection.end().catch(() => {});
  }

}

main().catch((err) => {
  console.error(`\n  ${red('FAILED')}  ${err.message}\n`);
  process.exitCode = 1;
});
