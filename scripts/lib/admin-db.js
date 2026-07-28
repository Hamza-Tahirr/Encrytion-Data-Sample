/**
 * CLI-only loader for elevated MySQL credentials.
 *
 * This module deliberately lives under scripts/. Nothing in src/ imports it, so
 * starting the web application never reads DB_ADMIN_USER or DB_ADMIN_PASSWORD
 * and never places those credentials in the long-running server process.
 *
 * Sources, in priority order:
 *   1. DB_ADMIN_USER / DB_ADMIN_PASSWORD already present in process.env. This is
 *      useful for CI and one-off PowerShell sessions.
 *   2. .env.admin in the project root. This is the normal local-development
 *      source and is git-ignored.
 *   3. An explicitly supplied bootstrap fallback. Only setup-app-user.js is
 *      allowed to use this while migrating an older .env whose DB_USER is still
 *      the administrator.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const dotenv = require('dotenv');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const ADMIN_ENV_PATH = path.join(PROJECT_ROOT, '.env.admin');

function nonBlank(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function credentialPair(source, label) {
  const hasUser = nonBlank(source.DB_ADMIN_USER);
  const hasPassword = nonBlank(source.DB_ADMIN_PASSWORD);

  if (hasUser !== hasPassword) {
    const missing = hasUser ? 'DB_ADMIN_PASSWORD' : 'DB_ADMIN_USER';
    throw new Error(
      `${label} contains only half of the admin credential pair; ${missing} is missing. ` +
        'Set both values or neither.'
    );
  }

  if (!hasUser) return null;
  return {
    user: source.DB_ADMIN_USER.trim(),
    password: source.DB_ADMIN_PASSWORD,
  };
}

function readAdminEnvFile() {
  let bytes;
  try {
    bytes = fs.readFileSync(ADMIN_ENV_PATH);
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new Error(`Could not read ${ADMIN_ENV_PATH}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = dotenv.parse(bytes);
  } catch (err) {
    throw new Error(`Could not parse ${ADMIN_ENV_PATH}: ${err.message}`);
  }

  return credentialPair(parsed, ADMIN_ENV_PATH);
}

/**
 * Load the elevated account without ever adding it to src/config.js.
 *
 * @param {object} options
 * @param {boolean} options.allowBootstrapFallback
 * @param {{user:string,password:string}|null} options.bootstrapFallback
 * @param {string} options.purpose Human-readable command name for errors.
 */
function loadAdminCredentials(options = {}) {
  const {
    allowBootstrapFallback = false,
    bootstrapFallback = null,
    purpose = 'This command',
  } = options;

  const fromProcess = credentialPair(process.env, 'The process environment');
  if (fromProcess) {
    return Object.freeze({ ...fromProcess, source: 'process environment', bootstrap: false });
  }

  const fromFile = readAdminEnvFile();
  if (fromFile) {
    return Object.freeze({
      ...fromFile,
      source: path.relative(PROJECT_ROOT, ADMIN_ENV_PATH),
      bootstrap: false,
    });
  }

  if (
    allowBootstrapFallback &&
    bootstrapFallback &&
    nonBlank(bootstrapFallback.user) &&
    nonBlank(bootstrapFallback.password)
  ) {
    return Object.freeze({
      user: bootstrapFallback.user.trim(),
      password: bootstrapFallback.password,
      source: 'bootstrap DB_USER / DB_PASSWORD from .env',
      bootstrap: true,
    });
  }

  throw new Error(
    `${purpose} needs elevated MySQL credentials, but none were found.\n` +
      '  Copy .env.admin.example to .env.admin and set both:\n' +
      '    DB_ADMIN_USER=<your MySQL administrator>\n' +
      '    DB_ADMIN_PASSWORD=<that account password>\n' +
      '  Or set those two variables in the current process environment.\n' +
      '  Admin credentials do not belong in .env; the web process must never load them.'
  );
}

/**
 * Quote a one-line value so dotenv parses it back byte-for-byte.
 *
 * Single-quoted dotenv values preserve backslashes literally (double quotes turn
 * the two characters "\n" into a newline). dotenv strips only the outermost
 * quotes, so an embedded single quote also round-trips unchanged.
 */
function quoteEnvValue(value) {
  const text = String(value);
  if (/[\r\n\u2028\u2029]/.test(text)) {
    throw new Error(
      'Credential values containing a newline cannot be written safely to an env file. ' +
        'Use --no-write-env with process-level secrets instead.'
    );
  }
  return `'${text}'`;
}

function adminEnvContents(credentials) {
  if (!credentials || !nonBlank(credentials.user) || !nonBlank(credentials.password)) {
    throw new Error('Cannot write .env.admin: both admin username and password are required.');
  }

  return (
    '# Elevated MySQL credentials for local CLI tooling only.\n' +
    '# This file is git-ignored. The web application never loads it.\n' +
    `DB_ADMIN_USER=${quoteEnvValue(credentials.user.trim())}\n` +
    `DB_ADMIN_PASSWORD=${quoteEnvValue(credentials.password)}\n`
  );
}

/**
 * Atomic private-file writer used for .env.admin and .env migration.
 *
 * The temporary file is created beside the target, flushed, and renamed over it,
 * so a crash cannot leave a half-written credential file. Mode 0600 is enforced
 * where the platform honours POSIX modes. Windows protects the file through the
 * user's directory ACL; Node's mode flag is advisory there.
 */
async function atomicWritePrivateFile(targetPath, contents) {
  const directory = path.dirname(targetPath);
  const tempPath = path.join(
    directory,
    `${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`
  );

  await fsp.mkdir(directory, { recursive: true });

  let handle;
  try {
    handle = await fsp.open(tempPath, 'wx', 0o600);
    await handle.writeFile(contents, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await fsp.chmod(tempPath, 0o600).catch(() => {});
    await fsp.rename(tempPath, targetPath);
    await fsp.chmod(targetPath, 0o600).catch(() => {});
  } finally {
    if (handle) await handle.close().catch(() => {});
    await fsp.unlink(tempPath).catch((err) => {
      if (err.code !== 'ENOENT') throw err;
    });
  }
}

async function writeAdminEnvFile(credentials) {
  await atomicWritePrivateFile(ADMIN_ENV_PATH, adminEnvContents(credentials));
}

module.exports = {
  PROJECT_ROOT,
  ADMIN_ENV_PATH,
  loadAdminCredentials,
  quoteEnvValue,
  atomicWritePrivateFile,
  writeAdminEnvFile,
};
