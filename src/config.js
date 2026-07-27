/**
 * config.js
 * ---------------------------------------------------------------------------
 * Reads settings from the .env file, validates them, and exports one frozen
 * object that the rest of the app imports.
 *
 * WHY A FILE JUST FOR THIS?
 *   1. Secrets stay out of the source code, so the code is safe to push to
 *      GitHub. (Remember: .env is in .gitignore.)
 *   2. If a required setting is missing we crash NOW, at startup, with a clear
 *      message - instead of at 2am when a user submits a form and gets a
 *      mysterious "undefined" error.
 *   3. One place to look when you wonder "where does this value come from?".
 */

'use strict';

const path = require('node:path');

// Load .env into process.env. Must happen before we read process.env below.
// quiet: true suppresses dotenv's promotional startup banner, which otherwise
// clutters the top of every command's output.
require('dotenv').config({ quiet: true });

/**
 * Read a required setting. Throws if it is missing or blank.
 */
function required(key) {
  const value = process.env[key];
  if (value === undefined || value.trim() === '') {
    throw new Error(
      `Missing required setting "${key}". Add it to your .env file. ` +
        `(Copy .env.example to .env if you have not already.)`
    );
  }
  return value.trim();
}

/**
 * Read an optional setting, falling back to a default.
 */
function optional(key, fallback) {
  const value = process.env[key];
  return value === undefined || value.trim() === '' ? fallback : value.trim();
}

/**
 * Read a setting that must be a positive whole number.
 * Guards against typos like DB_PORT=33O7 (letter O instead of zero).
 */
function positiveInt(key, fallback) {
  const raw = optional(key, String(fallback));
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`Setting "${key}" must be a positive whole number, got "${raw}".`);
  }
  return n;
}

const projectRoot = path.resolve(__dirname, '..');
const uploadDirSetting = optional('UPLOAD_DIR', 'uploads');

const config = Object.freeze({
  env: optional('NODE_ENV', 'development'),
  isProduction: optional('NODE_ENV', 'development') === 'production',
  port: positiveInt('PORT', 3000),

  projectRoot,

  db: Object.freeze({
    host: optional('DB_HOST', '127.0.0.1'),
    port: positiveInt('DB_PORT', 3307),
    user: required('DB_USER'),
    password: required('DB_PASSWORD'),
    database: required('DB_NAME'),
    connectionLimit: positiveInt('DB_CONNECTION_LIMIT', 10),
  }),

  upload: Object.freeze({
    // path.resolve turns "uploads" into an absolute path. Absolute paths
    // remove any doubt about which folder we mean, no matter which directory
    // the server was started from.
    dir: path.isAbsolute(uploadDirSetting)
      ? uploadDirSetting
      : path.resolve(projectRoot, uploadDirSetting),
    maxBytes: positiveInt('MAX_UPLOAD_MB', 5) * 1024 * 1024,
    maxMb: positiveInt('MAX_UPLOAD_MB', 5),
  }),

  /* NOTE: ADMIN_USER / ADMIN_PASSWORD are gone.
   *
   * The admin area used HTTP Basic auth with a shared password. That is now
   * replaced by Google Sign-In with a per-person allowlist, so there is no
   * application password left to configure - or to leak, or to forget to change
   * from the default. Any ADMIN_PASSWORD still sitting in your .env is dead
   * config and can be deleted. */

  /* Google Sign-In.
   *
   * NOT `required()`, deliberately. Without these the app still starts and still
   * serves the public CV form - only the admin login is unavailable, and /login
   * explains exactly what is missing. Refusing to boot at all would mean nobody
   * could see the form either, which is a worse outcome for one absent setting.
   *
   * `configured` is what the routes branch on. */
  google: Object.freeze({
    clientId: optional('GOOGLE_CLIENT_ID', ''),
    clientSecret: optional('GOOGLE_CLIENT_SECRET', ''),
    redirectUri: optional(
      'GOOGLE_REDIRECT_URI',
      `http://localhost:${positiveInt('PORT', 3000)}/auth/google/callback`
    ),
    configured:
      optional('GOOGLE_CLIENT_ID', '') !== '' &&
      optional('GOOGLE_CLIENT_SECRET', '') !== '',
    /* Let the test suite point the token exchange and the key set at local stubs
     * instead of Google.
     *
     * Read from the environment rather than exposing a `_setKeysForTesting()`
     * hook, deliberately: there is then NO test-only branch inside the
     * production code path. The verification logic that runs in the tests is
     * byte-for-byte the logic that runs in production - only the URL differs.
     * A test that exercises a special code path proves less than it appears to. */
    tokenUrlOverride: optional('GOOGLE_TOKEN_URL_OVERRIDE', ''),
    jwksUrlOverride: optional('GOOGLE_JWKS_URL_OVERRIDE', ''),
  }),

  /* Who may sign in.
   *
   * AUTHORIZED_USERS holds HMAC-SHA256 hashes, never email addresses. Reading
   * this file - or the whole repository - tells you nothing about who is allowed
   * in. Generate an entry with:
   *
   *     npm run authorize -- someone@example.com
   *
   * See crypto.js allowlistHash for why it is an HMAC and not a plain hash. */
  auth: Object.freeze({
    allowedHashes: Object.freeze(
      optional('AUTHORIZED_USERS', '')
        .split(',')
        .map((entry) => entry.trim().toLowerCase())
        // Ignore anything that is not a 64-character hex string. A typo or a
        // stray comma then fails closed - it can never accidentally match.
        .filter((entry) => /^[0-9a-f]{64}$/.test(entry))
    ),
  }),

  session: Object.freeze({
    ttlSeconds: positiveInt('SESSION_TTL_HOURS', 8) * 3600,
    /* Bump this number in .env to invalidate every existing session at once.
     * The escape hatch for stateless tokens: you cannot revoke one, but you can
     * revoke all of them, instantly, without a database. */
    epoch: positiveInt('SESSION_EPOCH', 1),
  }),

  /* Encryption settings.
   *
   * The key ring is built ONCE, here at startup. Two reasons that matters:
   *
   *   1. A bad or missing key crashes the app immediately with a clear message,
   *      instead of failing on the first submission - by which point you may
   *      have already told users the form works.
   *   2. HKDF derivation is not free. Doing it once and reusing the result costs
   *      nothing per request; doing it per request would be wasteful and would
   *      keep re-reading the master key into memory.
   *
   * ENCRYPTION_ENABLED exists only so the migration script can run with it off
   * while it converts existing plaintext rows. Leave it true. */
  encryption: Object.freeze(
    (() => {
      const enabled = optional('ENCRYPTION_ENABLED', 'true').toLowerCase() !== 'false';
      if (!enabled) {
        return { enabled: false, keys: null };
      }
      // Required inside the closure so the error only fires when encryption is
      // actually in use.
      const cryptoModule = require('./crypto');
      return {
        enabled: true,
        keys: cryptoModule.createKeyRing(required('ENCRYPTION_KEY')),
      };
    })()
  ),

  /* How many submissions one IP address may make per time window.
   *
   * Configurable rather than hard-coded for a practical reason: the automated
   * test suite posts around twenty CVs in a few seconds and would trip a limit
   * of 10, so it raises this value. Keep the real default low - it is what
   * protects a live form from a script posting thousands of entries. */
  rateLimit: Object.freeze({
    max: positiveInt('RATE_LIMIT_MAX', 10),
    windowMs: positiveInt('RATE_LIMIT_WINDOW_MINUTES', 15) * 60 * 1000,
  }),
});

module.exports = config;
