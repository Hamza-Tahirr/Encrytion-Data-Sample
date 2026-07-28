#!/usr/bin/env node
/**
 * Create (or re-tighten) the restricted MySQL account used by the web server.
 *
 *   npm run db:app-user
 *   npm run db:app-user -- --check
 *   npm run db:app-user -- --no-write-env
 *   npm run db:app-user -- --help
 *
 * Elevated credentials are loaded only by scripts/lib/admin-db.js. They never
 * enter src/config.js and therefore never enter the long-running web process.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const {
  loadAdminCredentials,
  quoteEnvValue,
  atomicWritePrivateFile,
  writeAdminEnvFile,
} = require('./lib/admin-db');

const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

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
${bold('Create and switch to the restricted cv_app MySQL account')}

  npm run db:app-user
      Create/re-tighten cv_app, generate a new random password, verify its exact
      grants, move the administrator credentials to .env.admin, and atomically
      update .env so the web server uses cv_app. The password is never printed.

  npm run db:app-user -- --check
      Read SHOW GRANTS and verify only. No CREATE, ALTER, REVOKE, GRANT, password
      rotation or file write occurs.

  npm run db:app-user -- --no-write-env
      Change/verify MySQL but do not write .env or .env.admin. Supply the app
      password in the current process as CV_APP_PASSWORD. If .env already uses
      cv_app, its existing DB_PASSWORD may be reused. The password is not printed.

  npm run db:app-user -- --help
      Print this text. No configuration, files or database are read.

Admin credentials normally live in the git-ignored .env.admin file:
  DB_ADMIN_USER=<administrator>
  DB_ADMIN_PASSWORD=<administrator password>

For the one-time migration from the old layout, this command alone may bootstrap
from DB_USER / DB_PASSWORD in .env, then moves that pair to .env.admin after the
grant change succeeds.
`;

function parseArgs(argv) {
  const options = { help: false, check: false, writeEnv: true };

  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--check') options.check = true;
    else if (arg === '--no-write-env') options.writeEnv = false;
    else {
      throw new Error(
        `Unknown option "${arg}". Valid options are --help, --check and --no-write-env.`
      );
    }
  }

  return options;
}

function generatePassword() {
  /* The random body carries 256 bits of entropy. The short prefix guarantees
   * compatibility with MySQL installations enforcing mixed-case/digit/symbol
   * password classes instead of relying on probability to include each class. */
  return `Aa1!${crypto.randomBytes(32).toString('base64url')}`;
}

function quoteIdentifier(value) {
  return `\`${String(value).replace(/`/g, '``')}\``;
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

function appPasswordFor(options, config) {
  if (options.writeEnv) return generatePassword();

  if (typeof process.env.CV_APP_PASSWORD === 'string' && process.env.CV_APP_PASSWORD !== '') {
    return process.env.CV_APP_PASSWORD;
  }
  if (config.db.user === APP_USER && config.db.password) {
    return config.db.password;
  }

  throw new Error(
    '--no-write-env needs CV_APP_PASSWORD in the current process environment. ' +
      'It is consumed without being printed.'
  );
}

/**
 * Prepare the new .env text without writing it. This runs before MySQL changes so
 * a malformed/missing .env cannot be discovered only after the password rotated.
 */
async function migratedAppEnv(projectRoot, appPassword) {
  const envPath = path.join(projectRoot, '.env');
  let original;
  try {
    original = await fs.readFile(envPath, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') {
      throw new Error(
        'Cannot switch the web credentials because .env does not exist. ' +
          'Copy .env.example to .env first, or use --no-write-env.'
      );
    }
    throw err;
  }

  const replacements = new Map([
    ['DB_USER', quoteEnvValue(APP_USER)],
    ['DB_PASSWORD', quoteEnvValue(appPassword)],
  ]);
  const remove = new Set(['DB_ADMIN_USER', 'DB_ADMIN_PASSWORD', 'CV_APP_PASSWORD']);
  const written = new Set();
  const output = [];

  for (const line of original.split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (!match) {
      output.push(line);
      continue;
    }

    const key = match[1];
    if (remove.has(key)) continue;
    if (!replacements.has(key)) {
      output.push(line);
      continue;
    }
    if (!written.has(key)) {
      output.push(`${key}=${replacements.get(key)}`);
      written.add(key);
    }
    /* Duplicate definitions are dropped. Leaving one later in the file would
     * silently override the restricted credentials we just wrote. */
  }

  for (const [key, value] of replacements) {
    if (!written.has(key)) output.push(`${key}=${value}`);
  }

  while (output.length > 0 && output[output.length - 1] === '') output.pop();
  return { envPath, contents: output.join('\n') + '\n' };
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

  /* Lazy by design: --help above neither reads .env nor derives encryption keys. */
  const config = require('../src/config');
  const bootstrap =
    config.db.user === APP_USER
      ? null
      : { user: config.db.user, password: config.db.password };
  const admin = loadAdminCredentials({
    purpose: options.check ? 'Checking the restricted account' : 'Creating the restricted account',
    allowBootstrapFallback: true,
    bootstrapFallback: bootstrap,
  });

  console.log(`\n${bold(options.check ? 'Check restricted MySQL grants' : 'Create restricted MySQL account')}`);
  console.log(`  server   : ${config.db.host}:${config.db.port}/${config.db.database}`);
  console.log(`  admin    : ${admin.user} (${admin.source})`);
  console.log(`  app      : ${APP_USER}@${APP_HOST}\n`);

  const appPassword = options.check ? null : appPasswordFor(options, config);
  if (!options.check && options.writeEnv) {
    /* Preflight both admin values before changing MySQL. A newline-bearing
     * password cannot be represented in our one-line env format, and discovering
     * that only after rotating cv_app would be an avoidable partial migration. */
    quoteEnvValue(admin.user);
    quoteEnvValue(admin.password);
  }
  const preparedEnv =
    !options.check && options.writeEnv
      ? await migratedAppEnv(config.projectRoot, appPassword)
      : null;

  let connection;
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

    if (!options.check) {
      console.log(`  ${bold('1.')} create the account if absent and rotate its random password`);
      await connection.query(
        `CREATE USER IF NOT EXISTS ${account} IDENTIFIED BY ${connection.escape(appPassword)}`
      );
      await connection.query(
        `ALTER USER ${account} IDENTIFIED BY ${connection.escape(appPassword)}`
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
        console.log(
          `     ${grant.table.padEnd(26)} ${green(grant.privileges.join(', ').padEnd(22))} ` +
            `${dim(grant.why)}`
        );
      }
    }

    console.log(`\n  ${bold(options.check ? 'Verification' : '4. exact verification')}`);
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

    if (options.check) {
      console.log(`\n  ${green('Read-only check complete.')} Nothing was changed.\n`);
      return;
    }
  } catch (err) {
    if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      throw new Error(
        `MySQL refused the administrator "${admin.user}". Check .env.admin.`
      );
    }
    if (err.code === 'ECONNREFUSED') {
      throw new Error(`Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
    }
    throw err;
  } finally {
    if (connection) await connection.end().catch(() => {});
  }

  if (options.writeEnv) {
    /* Write the admin file first. If the second atomic rename fails, .env still
     * contains the old working administrator login rather than locking the user
     * out while the only surviving admin credential was lost. */
    await writeAdminEnvFile(admin);
    await atomicWritePrivateFile(preparedEnv.envPath, preparedEnv.contents);

    console.log(`\n  ${bold('5. credentials moved without printing either password')}`);
    console.log(`     ${green('written')}  .env.admin  (CLI administrator only)`);
    console.log(`     ${green('written')}  .env        (web server now uses cv_app)`);
    console.log(`\n  Restart the server, then run:  npm run db:app-user -- --check\n`);
  } else {
    console.log(
      `\n  ${yellow('Environment files were not changed (--no-write-env).')}\n` +
        '  The supplied CV_APP_PASSWORD was consumed but was not printed.\n'
    );
  }
}

main().catch((err) => {
  console.error(`\n  ${red('FAILED')}  ${err.message}\n`);
  process.exitCode = 1;
});
