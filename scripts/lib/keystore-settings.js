'use strict';

/**
 * The two key-share store connection settings, read straight from .env.
 *
 * ===========================================================================
 *  WHY THIS DOES NOT USE src/config.js
 * ===========================================================================
 * src/config.js builds the encryption key ring at module load, and once the key
 * lives in the split store that ring can only be built by a process the launcher
 * has already handed the reconstructed key to.
 *
 * The two tools that MANAGE the store - keystore:init and keystore:check - run
 * before that is true. keystore:init runs when the store does not exist yet;
 * keystore:check exists precisely to diagnose a store that cannot produce a key.
 * Requiring src/config.js from either produced a circular failure: the check that
 * tells you why the key is unavailable could not run without the key, and its own
 * error message helpfully suggested running the check.
 *
 * So these two tools read the file directly. They need six values each and no key
 * material at all, which is the whole reason they can.
 */

const fs = require('node:fs');
const path = require('node:path');
const dotenv = require('dotenv');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const ENV_PATH = path.join(PROJECT_ROOT, '.env');

function readEnv() {
  try {
    return dotenv.parse(fs.readFileSync(ENV_PATH));
  } catch (err) {
    if (err.code === 'ENOENT') {
      throw new Error(
        'No .env file. Copy .env.example to .env and fill in the database settings first.'
      );
    }
    throw err;
  }
}

/** A positive integer, or the fallback when the value is absent or malformed. */
function positiveIntOr(value, fallback) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

/**
 * @returns {{a: object, b: object, configured: boolean, values: object,
 *            hints: {a: {host: string, port: number}, b: {host: string, port: number}}}}
 */
function loadKeystoreSettings() {
  const values = readEnv();

  /* Both stores default to the application's own MySQL server, because that is
   * where the two schemas live until they move into separate containers. Moving
   * them is then SHARE_A_HOST/PORT and SHARE_B_HOST/PORT changing and nothing
   * else - no re-split, no schema change, no code change. */
  const dbHost = values.DB_HOST || '127.0.0.1';
  const dbPort = positiveIntOr(values.DB_PORT, 3307);

  const store = (prefix, defaultDatabase) => ({
    host: values[`${prefix}_HOST`] || dbHost,
    port: positiveIntOr(values[`${prefix}_PORT`], dbPort),
    database: values[`${prefix}_DATABASE`] || defaultDatabase,
    user: values[`${prefix}_USER`] || '',
    password: values[`${prefix}_PASSWORD`] || '',
  });

  const a = store('SHARE_A', 'cv_keyshare_a');
  const b = store('SHARE_B', 'cv_keyshare_b');

  return {
    a,
    b,
    /* BOTH accounts, never one. A half-configured store that silently fell back to
     * an ENCRYPTION_KEY line would be the exact state this feature exists to end. */
    configured: a.user !== '' && b.user !== '',
    values,
    /* Host and port only. keystore:init needs somewhere to CREATE the schemas, at a
     * point when the restricted accounts do not exist yet, so it cannot use the
     * settings above. */
    hints: {
      a: { host: a.host, port: a.port },
      b: { host: b.host, port: b.port },
    },
    projectRoot: PROJECT_ROOT,
    envPath: ENV_PATH,
  };
}

module.exports = { loadKeystoreSettings, PROJECT_ROOT, ENV_PATH };
