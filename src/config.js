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

const sourceProjectRoot = path.resolve(__dirname, '..');
/* Test/recovery harnesses need logs and uploads outside the real project while
 * exercising the unmodified modules. Honour an explicit absolute root only in
 * NODE_ENV=test; production/development can never be redirected accidentally by
 * a stray environment variable. */
const testProjectRoot = optional('CV_TEST_PROJECT_ROOT', '');
if (testProjectRoot && optional('NODE_ENV', 'development') !== 'test') {
  throw new Error('CV_TEST_PROJECT_ROOT is allowed only when NODE_ENV=test.');
}
const projectRoot = testProjectRoot
  ? path.resolve(testProjectRoot)
  : sourceProjectRoot;
const uploadDirSetting = optional('UPLOAD_DIR', 'uploads');

const config = Object.freeze({
  env: optional('NODE_ENV', 'development'),
  isProduction: optional('NODE_ENV', 'development') === 'production',
  port: positiveInt('PORT', 3000),

  projectRoot,

  /* The only database credentials the long-running web process may load.
   *
   * DB_USER must be the restricted cv_app account described in db/02. Elevated
   * credentials deliberately do not exist in this config object and do not belong
   * in .env. CLI tools that genuinely need DDL/DELETE load .env.admin through
   * scripts/lib/admin-db.js, a module nothing under src/ imports. */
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

  /* NOTE: ADMIN_USER / ADMIN_PASSWORD and all GOOGLE_* settings are gone.
   *
   * The admin area first used HTTP Basic auth with a shared password, then Google
   * Sign-In. Both are replaced by an emailed six-digit code plus a per-person
   * allowlist. There is no application password left to configure, and no external
   * identity provider to register with. Any ADMIN_PASSWORD or GOOGLE_* line still
   * sitting in your .env is dead config and can be deleted. */

  /** Shown in the login email's subject and body. */
  appName: optional('APP_NAME', 'CV Collector'),

  /* SMTP, for delivering login codes.
   *
   * NOT `required()`, deliberately. With no SMTP the app still starts and login
   * still WORKS - the code is written to the server console and an authenticated,
   * encrypted record is appended to logs/login-codes.enc. So the whole flow is
   * usable before you have arranged an email provider without leaving a plaintext
   * code or recipient address on disk.
   *
   * The previous Google Sign-In version could not be used at all until an OAuth
   * client existed. A login that is unusable until an external service is set up
   * is a dead end; one that degrades to "the code is in your terminal" is not.
   *
   * The fallback REFUSES to run when NODE_ENV=production - see src/mailer.js. */
  smtp: Object.freeze({
    host: optional('SMTP_HOST', ''),
    port: positiveInt('SMTP_PORT', 587),
    user: optional('SMTP_USER', ''),
    password: optional('SMTP_PASSWORD', ''),
    /* Many providers reject a From that is not the authenticated mailbox, so
     * default to the SMTP user rather than inventing an address. */
    from: optional('SMTP_FROM', optional('SMTP_USER', 'no-reply@localhost')),
    // Host alone decides. A local relay may legitimately need no credentials.
    configured: optional('SMTP_HOST', '') !== '',
  }),

  /* The login codes.
   *
   * These three numbers ARE the security of a six-digit code - its secrecy is
   * worth almost nothing on its own, since a million possibilities can be
   * exhausted in under a second. The arithmetic is worked through in src/otp.js.
   * Loosen any of them and think about what it does to that calculation. */
  otp: Object.freeze({
    ttlSeconds: positiveInt('OTP_TTL_MINUTES', 10) * 60,
    // Attempts per code. On the last failure the code is destroyed, not just
    // rejected - otherwise guessing is unlimited.
    maxAttempts: positiveInt('OTP_MAX_ATTEMPTS', 5),
    // Per-address cooldown, so nobody can flood a real inbox with "resend".
    resendCooldownSeconds: positiveInt('OTP_RESEND_COOLDOWN_SECONDS', 60),
    // Per-IP limit on requesting codes. The number the brute-force maths rests on.
    maxRequestsPerWindow: positiveInt('OTP_MAX_REQUESTS_PER_WINDOW', 5),
    requestWindowMinutes: positiveInt('OTP_REQUEST_WINDOW_MINUTES', 15),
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
