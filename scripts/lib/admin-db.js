/**
 * CLI-only access to the administrator section installed by vault-preload.
 *
 * Nothing under src/ imports this module. The normal server launcher decrypts
 * only the application vault, so DB_ADMIN_* never enters the web process.
 */

'use strict';

const path = require('node:path');
const { getAll } = require('../../src/config-source');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');

function nonBlank(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function credentialPair(source, label) {
  const hasUser = nonBlank(source.DB_ADMIN_USER);
  const hasPassword = nonBlank(source.DB_ADMIN_PASSWORD);

  if (hasUser !== hasPassword) {
    const missing = hasUser ? 'DB_ADMIN_PASSWORD' : 'DB_ADMIN_USER';
    throw new Error(`${label} is incomplete; ${missing} is missing.`);
  }
  if (!hasUser) return null;

  return Object.freeze({
    user: source.DB_ADMIN_USER.trim(),
    password: source.DB_ADMIN_PASSWORD,
    source: 'encrypted admin vault',
    bootstrap: false,
  });
}

/**
 * Load elevated credentials from the private in-memory vault session.
 *
 * There is intentionally no process-environment, plaintext-file, or application
 * credential fallback. An admin command launched without `vault-run --admin`
 * fails before opening a database connection.
 */
function loadAdminCredentials(options = {}) {
  const purpose = options.purpose || 'This command';
  let values;
  try {
    values = getAll('admin');
  } catch {
    throw new Error(
      `${purpose} needs the encrypted admin vault. Run it through its documented npm command.`
    );
  }

  const credentials = credentialPair(values, 'The encrypted admin vault');
  if (credentials) return credentials;

  throw new Error(`${purpose} needs both administrator credentials in the encrypted admin vault.`);
}

module.exports = Object.freeze({
  PROJECT_ROOT,
  loadAdminCredentials,
});
