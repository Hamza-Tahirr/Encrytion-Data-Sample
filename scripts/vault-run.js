#!/usr/bin/env node

/**
 * Password-vault launcher.
 *
 * Usage:
 *   node scripts/vault-run.js [--admin] -- <project entry point> [arguments]
 *
 * The vault password is accepted only from a hidden local terminal prompt.
 * Decrypted configuration is passed to the real Node entry point over inherited
 * anonymous pipe descriptor 3. It is never written to argv, process.env, or a
 * plaintext file.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const {
  APP_KEY_ALLOWLIST,
  ADMIN_KEY_ALLOWLIST,
  MAX_ENVELOPE_BYTES,
  MAX_PASSWORD_BYTES,
  openPayload,
} = require('./lib/vault-envelope');
const { promptSecret } = require('./lib/secret-prompt');
const { PROTOCOL, MAX_PIPE_BYTES } = require('../src/config-source');

const PROJECT_ROOT = fs.realpathSync.native(path.resolve(__dirname, '..'));
const PRELOAD_PATH = path.join(PROJECT_ROOT, 'scripts', 'lib', 'vault-preload.js');
const APP_VAULT_PATH = path.join(PROJECT_ROOT, '.env.vault');
const ADMIN_VAULT_PATH = path.join(PROJECT_ROOT, '.env.admin.vault');
const LEGACY_APP_PATH = path.join(PROJECT_ROOT, '.env');
const LEGACY_ADMIN_PATH = path.join(PROJECT_ROOT, '.env.admin');
const PENDING_DELETE_APP_PATH = path.join(
  PROJECT_ROOT,
  '.vault-legacy-app.pending-delete'
);
const PENDING_DELETE_ADMIN_PATH = path.join(
  PROJECT_ROOT,
  '.vault-legacy-admin.pending-delete'
);
const MIGRATION_MARKER_PATH = path.join(PROJECT_ROOT, '.vault-migration-pending');
const PIPE_ENV_NAME = 'CV_CONFIG_PIPE_FD';
const PIPE_FD = 3;
const MAX_MARKER_BYTES = 4096;
const ENTRY_POINT_SCOPES = new Map([
  ['src/server.js', 'app'],
  ['scripts/keygen.js', 'app'],
  ['scripts/db-backup.js', 'app'],
  ['scripts/show-data.js', 'app'],
  ['scripts/check-db.js', 'app'],
  ['scripts/seed-demo.js', 'app'],
  ['scripts/show-raw.js', 'app'],
  ['scripts/decrypt-file.js', 'app'],
  ['scripts/mail-test.js', 'app'],
  ['scripts/audit-show.js', 'app'],
  ['scripts/audit-verify.js', 'app'],
  ['scripts/auth-test.js', 'app'],
  ['scripts/least-privilege-test.js', 'app'],
  ['scripts/setup-db.js', 'admin'],
  ['scripts/setup-app-user.js', 'admin'],
  ['scripts/db-restore.js', 'admin'],
  ['scripts/reset-data.js', 'admin'],
  ['scripts/migrate-encrypt.js', 'admin'],
  ['scripts/migrate-audit-index.js', 'admin'],
  ['scripts/backup-roundtrip-test.js', 'admin'],
  ['scripts/e2e-test.js', 'admin'],
  ['scripts/e2e-isolated.js', 'admin'],
]);

class SafeLaunchError extends Error {}

function pathState(targetPath) {
  try {
    const stat = fs.lstatSync(targetPath);
    return Object.freeze({
      exists: true,
      regular: stat.isFile() && !stat.isSymbolicLink(),
      stat,
    });
  } catch (error) {
    if (error.code === 'ENOENT') {
      return Object.freeze({ exists: false, regular: false, stat: null });
    }
    throw new SafeLaunchError(`Cannot inspect ${path.basename(targetPath)} safely.`);
  }
}

function readExactRegularFile(targetPath, maxBytes) {
  const initial = pathState(targetPath);
  if (!initial.exists) {
    throw new SafeLaunchError(`Required file ${path.basename(targetPath)} is missing.`);
  }
  if (!initial.regular) {
    throw new SafeLaunchError(`${path.basename(targetPath)} must be a regular file.`);
  }

  let descriptor;
  let bytes;
  try {
    descriptor = fs.openSync(targetPath, 'r');
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile()) {
      throw new SafeLaunchError(`${path.basename(targetPath)} changed while opening.`);
    }
    if (stat.size < 1 || stat.size > maxBytes) {
      throw new SafeLaunchError(`${path.basename(targetPath)} has an invalid size.`);
    }
    bytes = fs.readFileSync(descriptor);
    const current = fs.lstatSync(targetPath);
    const sameIdentity =
      initial.stat.dev === stat.dev &&
      initial.stat.ino === stat.ino &&
      initial.stat.size === stat.size &&
      initial.stat.birthtimeMs === stat.birthtimeMs &&
      stat.dev === current.dev &&
      stat.ino === current.ino &&
      stat.size === current.size &&
      stat.birthtimeMs === current.birthtimeMs;
    if (
      bytes.length < 1 ||
      bytes.length > maxBytes ||
      bytes.length !== stat.size ||
      current.isSymbolicLink() ||
      !current.isFile() ||
      !sameIdentity
    ) {
      bytes.fill(0);
      throw new SafeLaunchError(`${path.basename(targetPath)} changed while reading.`);
    }
    return bytes;
  } catch (error) {
    if (bytes) bytes.fill(0);
    if (error instanceof SafeLaunchError) throw error;
    throw new SafeLaunchError(`Cannot read ${path.basename(targetPath)} safely.`);
  } finally {
    if (descriptor !== undefined) {
      try {
        fs.closeSync(descriptor);
      } catch {
        // A read error is already a launch failure; never replace it here.
      }
    }
  }
}

function validateMigrationMarker() {
  const bytes = readExactRegularFile(MIGRATION_MARKER_PATH, MAX_MARKER_BYTES);
  let marker;
  try {
    try {
      marker = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new SafeLaunchError('The vault migration marker is invalid.');
    }
    const keys =
      marker && typeof marker === 'object' && !Array.isArray(marker)
        ? Object.keys(marker).sort()
        : [];
    if (
      keys.join(',') !==
        'admin,adminSourceHmac,adminVaultSha256,app,appSourceHmac,appVaultSha256,createdAt,masterKeySha256,schema,state' ||
      marker.schema !== 'cv-collector/vault-migration/4' ||
      marker.state !== 'validation-pending' ||
      marker.app !== 'original' ||
      marker.admin !== 'original' ||
      typeof marker.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(marker.createdAt)) ||
      new Date(marker.createdAt).toISOString() !== marker.createdAt ||
      !/^[0-9a-f]{64}$/.test(marker.appSourceHmac) ||
      !/^[0-9a-f]{64}$/.test(marker.adminSourceHmac) ||
      !/^[0-9a-f]{64}$/.test(marker.appVaultSha256) ||
      !/^[0-9a-f]{64}$/.test(marker.adminVaultSha256) ||
      !/^[0-9a-f]{64}$/.test(marker.masterKeySha256)
    ) {
      throw new SafeLaunchError('The vault migration marker is invalid.');
    }
    return Object.freeze({ ...marker });
  } finally {
    bytes.fill(0);
    marker = null;
  }
}

function assertSafeVaultState(needsAdmin) {
  const appVault = pathState(APP_VAULT_PATH);
  const adminVault = pathState(ADMIN_VAULT_PATH);
  const legacyApp = pathState(LEGACY_APP_PATH);
  const legacyAdmin = pathState(LEGACY_ADMIN_PATH);
  const pendingApp = pathState(PENDING_DELETE_APP_PATH);
  const pendingAdmin = pathState(PENDING_DELETE_ADMIN_PATH);
  const marker = pathState(MIGRATION_MARKER_PATH);

  if (!appVault.exists || !appVault.regular) {
    throw new SafeLaunchError('The encrypted application vault must be a regular file.');
  }

  if (marker.exists) {
    if (!marker.regular) {
      throw new SafeLaunchError('The vault migration marker must be a regular file.');
    }
    const migrationMarker = validateMigrationMarker();

    // During the one staged migration state both complete plaintext sources are
    // deliberately retained so read-only acceptance checks can run. Any partial
    // deletion remains blocked until cutover is repaired and finalized.
    if (
      !adminVault.exists ||
      !adminVault.regular ||
      !legacyApp.exists ||
      !legacyAdmin.exists ||
      !legacyApp.regular ||
      !legacyAdmin.regular ||
      pendingApp.exists ||
      pendingAdmin.exists
    ) {
      throw new SafeLaunchError(
        'Vault migration is incomplete; normal commands remain blocked.'
      );
    }
    return migrationMarker;
  }

  // After cutover, either legacy filename reappearing is a fail-closed event.
  if (legacyApp.exists || legacyAdmin.exists || pendingApp.exists || pendingAdmin.exists) {
    throw new SafeLaunchError(
      'Plaintext configuration exists without a verified migration marker; launch refused.'
    );
  }

  // The web server intentionally neither needs nor opens the administrator
  // vault. Admin tooling opts in explicitly and fails if that separate vault is
  // unavailable.
  if (needsAdmin && (!adminVault.exists || !adminVault.regular)) {
    throw new SafeLaunchError(
      'The encrypted administrator vault must be a regular file for this command.'
    );
  }
  return null;
}

function assertSha256Commitment(bytes, expectedHex, label) {
  let actual;
  let expected;
  try {
    actual = crypto.createHash('sha256').update(bytes).digest();
    expected = Buffer.from(expectedHex, 'hex');
    if (!crypto.timingSafeEqual(actual, expected)) {
      throw new SafeLaunchError(`${label} does not match the migration marker.`);
    }
  } finally {
    if (actual) actual.fill(0);
    if (expected) expected.fill(0);
  }
}

function assertSourceCommitment(pathname, kind, expectedHex, masterKey) {
  const bytes = readExactRegularFile(pathname, 128 * 1024);
  let actual;
  let expected;
  try {
    actual = crypto
      .createHmac('sha256', masterKey)
      .update(`cv-collector:vault-migration:source:${kind}:v1\0`, 'utf8')
      .update(bytes)
      .digest();
    expected = Buffer.from(expectedHex, 'hex');
    if (!crypto.timingSafeEqual(actual, expected)) {
      throw new SafeLaunchError(
        `The ${kind} plaintext source changed after vault sealing.`
      );
    }
  } finally {
    bytes.fill(0);
    if (actual) actual.fill(0);
    if (expected) expected.fill(0);
  }
}

function assertPendingSourcesMatch(marker, rawMasterKey) {
  let masterKey;
  let masterHash;
  let expectedMasterHash;
  try {
    masterKey = require('../src/crypto').parseMasterKey(rawMasterKey);
    masterHash = crypto.createHash('sha256').update(masterKey).digest();
    expectedMasterHash = Buffer.from(marker.masterKeySha256, 'hex');
    if (!crypto.timingSafeEqual(masterHash, expectedMasterHash)) {
      throw new SafeLaunchError('The app vault master key does not match the migration marker.');
    }
    assertSourceCommitment(
      LEGACY_APP_PATH,
      'app',
      marker.appSourceHmac,
      masterKey
    );
    assertSourceCommitment(
      LEGACY_ADMIN_PATH,
      'admin',
      marker.adminSourceHmac,
      masterKey
    );
  } finally {
    if (masterKey) masterKey.fill(0);
    if (masterHash) masterHash.fill(0);
    if (expectedMasterHash) expectedMasterHash.fill(0);
  }
}

function parseLauncherArguments(argv) {
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) {
    return Object.freeze({ help: true });
  }

  const separator = argv.indexOf('--');
  if (separator < 0 || separator === argv.length - 1) {
    throw new SafeLaunchError('Invalid vault-launcher arguments. Use --help for syntax.');
  }

  const controls = argv.slice(0, separator);
  let admin = false;
  for (const control of controls) {
    if (control !== '--admin' || admin) {
      throw new SafeLaunchError('Invalid vault-launcher arguments. Use --help for syntax.');
    }
    admin = true;
  }

  const target = argv[separator + 1];
  if (
    typeof target !== 'string' ||
    target === '' ||
    target.startsWith('-') ||
    path.isAbsolute(target)
  ) {
    throw new SafeLaunchError('Invalid project entry point.');
  }

  return Object.freeze({
    help: false,
    admin,
    target,
    targetArguments: argv.slice(separator + 2),
  });
}

function resolveProjectEntryPoint(relativeTarget) {
  const candidate = path.resolve(PROJECT_ROOT, relativeTarget);
  const relative = path.relative(PROJECT_ROOT, candidate);
  if (
    relative === '' ||
    relative === '..' ||
    relative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relative)
  ) {
    throw new SafeLaunchError('Project entry point must stay inside the project root.');
  }

  const state = pathState(candidate);
  if (!state.exists || !state.regular) {
    throw new SafeLaunchError('Project entry point must be a regular file.');
  }

  let realCandidate;
  try {
    realCandidate = fs.realpathSync.native(candidate);
  } catch {
    throw new SafeLaunchError('Project entry point could not be resolved safely.');
  }
  const realRelative = path.relative(PROJECT_ROOT, realCandidate);
  if (
    realRelative === '' ||
    realRelative === '..' ||
    realRelative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(realRelative)
  ) {
    throw new SafeLaunchError('Project entry point resolved outside the project root.');
  }
  return realCandidate;
}

function assertEntryPointScope(targetPath, adminRequested) {
  const relative = path.relative(PROJECT_ROOT, targetPath).split(path.sep).join('/');
  const requiredScope = ENTRY_POINT_SCOPES.get(relative);
  if (!requiredScope) {
    throw new SafeLaunchError('This project entry point is not approved for vault access.');
  }
  if ((requiredScope === 'admin') !== adminRequested) {
    throw new SafeLaunchError('The requested vault scope does not match this entry point.');
  }
}

function deleteEnvironmentKeyCaseInsensitive(environment, key) {
  const wanted = key.toUpperCase();
  for (const candidate of Object.keys(environment)) {
    if (candidate.toUpperCase() === wanted) {
      delete environment[candidate];
    }
  }
}

function buildChildEnvironment() {
  const environment = { ...process.env };
  for (const key of [...APP_KEY_ALLOWLIST, ...ADMIN_KEY_ALLOWLIST]) {
    deleteEnvironmentKeyCaseInsensitive(environment, key);
  }
  for (const key of [
    PIPE_ENV_NAME,
    'CV_ALLOW_SYNTHETIC_CONFIG',
    'NODE_OPTIONS',
    'NODE_PATH',
    'NODE_DEBUG',
    'MYSQL_PWD',
    'DOTENV_CONFIG_PATH',
    'DOTENV_CONFIG_ENCODING',
    'DOTENV_CONFIG_DEBUG',
    'DOTENV_CONFIG_OVERRIDE',
  ]) {
    deleteEnvironmentKeyCaseInsensitive(environment, key);
  }
  environment[PIPE_ENV_NAME] = String(PIPE_FD);
  return environment;
}

function encodePipePayload(app, admin) {
  const payload = admin
    ? { protocol: PROTOCOL, app, admin }
    : { protocol: PROTOCOL, app };
  let bytes;
  try {
    bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  } catch {
    throw new SafeLaunchError('Unlocked configuration could not be transferred safely.');
  }
  if (bytes.length < 1 || bytes.length > MAX_PIPE_BYTES) {
    bytes.fill(0);
    throw new SafeLaunchError('Unlocked configuration exceeds the transfer limit.');
  }
  return bytes;
}

/** Parse one of the plaintext env files into a plain object. */
function readLegacyEnvFile(targetPath) {
  try {
    // Required lazily - the vault path never needs dotenv.
    const dotenv = require('dotenv');
    return dotenv.parse(fs.readFileSync(targetPath));
  } catch (err) {
    if (err.code === 'ENOENT') return {};
    throw new SafeLaunchError(`Could not read ${path.basename(targetPath)}: ${err.message}`);
  }
}

/**
 * Reconstruct the master key from the two stores and launch the child with it.
 *
 * The reconstructed key is added to the app scope as ENCRYPTION_KEY, so
 * src/config.js finds it exactly where it expects and needs no knowledge of where it
 * came from. That is deliberate: the split store had to be addable without touching
 * every module that uses a key.
 */
async function runWithSplitKeyStore(targetPath, parsed, appValues) {
  const keystore = require(path.join(PROJECT_ROOT, 'src', 'keystore.js'));

  const numberOr = (value, fallback) => {
    const n = Number(value);
    return Number.isInteger(n) && n > 0 ? n : fallback;
  };
  const dbHost = appValues.DB_HOST || '127.0.0.1';
  const dbPort = numberOr(appValues.DB_PORT, 3307);

  const settings = {
    a: {
      host: appValues.SHARE_A_HOST || dbHost,
      port: numberOr(appValues.SHARE_A_PORT, dbPort),
      database: appValues.SHARE_A_DATABASE || 'cv_keyshare_a',
      user: appValues.SHARE_A_USER,
      password: appValues.SHARE_A_PASSWORD || '',
    },
    b: {
      host: appValues.SHARE_B_HOST || dbHost,
      port: numberOr(appValues.SHARE_B_PORT, dbPort),
      database: appValues.SHARE_B_DATABASE || 'cv_keyshare_b',
      user: appValues.SHARE_B_USER,
      password: appValues.SHARE_B_PASSWORD || '',
    },
  };

  let masterKey;
  try {
    masterKey = await keystore.loadMasterKey(settings);
  } catch (err) {
    /* ===================================================================
     *  ONE STORE IS DOWN. SHOW A PAGE, OR SAY NOTHING AT ALL?
     * ===================================================================
     * The default is unchanged and stays fail-closed: throw, print
     * SECURE LAUNCH FAILED, never open a port.
     *
     * MAINTENANCE_PAGE_ON_KEYSTORE_FAILURE=true swaps the silence for a 503 page.
     * It does NOT swap it for a degraded application. scripts/maintenance-server.js
     * holds no key, opens no database connection, sets no cookie and has no login
     * form - see the long header in that file for why a "log in anyway and show an
     * empty list" mode cannot be built without deleting the only authorization
     * check in the application, and why that would make taking one MySQL port
     * offline equivalent to defeating AES-256.
     *
     * Restricted to src/server.js on purpose. A keyless db:show, audit:verify or
     * db-backup is meaningless, and those scripts already refuse a null key ring;
     * silently handing them a maintenance page instead of an error would turn a
     * clear failure into a confusing one.
     */
    const wantsPage =
      /^true$/i.test(String(appValues.MAINTENANCE_PAGE_ON_KEYSTORE_FAILURE || '').trim()) &&
      path.relative(PROJECT_ROOT, targetPath).split(path.sep).join('/') === 'src/server.js';

    if (!wantsPage) throw new SafeLaunchError(err.message);

    console.error(`\n  KEY STORE UNAVAILABLE  ${err.message}`);
    return runMaintenanceServer(appValues.PORT, err.message);
  }

  let pipePayload;
  try {
    const app = { ...appValues, ENCRYPTION_KEY: masterKey.toString('hex') };
    /* Remove the share passwords from what the child receives. The application
     * itself never reconstructs the key - the launcher already did - so forwarding
     * the credentials that could fetch it again would be handing the child an
     * authority it has no use for. */
    for (const key of Object.keys(app)) {
      if (/^SHARE_[AB]_PASSWORD$/.test(key)) delete app[key];
    }

    const admin = parsed.admin ? readLegacyEnvFile(LEGACY_ADMIN_PATH) : null;
    pipePayload = encodePipePayload(app, admin);
  } finally {
    // The key exists in the pipe payload now; this copy has no further purpose.
    masterKey.fill(0);
  }

  return runChild(targetPath, parsed.targetArguments, pipePayload);
}

/**
 * Run the target directly, with no vault and no configuration pipe.
 *
 * Used when no .env.vault exists. The child then loads its settings the other
 * supported way: src/config-source.js reads the plaintext .env itself. See the long
 * comment at the top of that file for why that path exists and what it gives up.
 *
 * There is no preload and no file descriptor 3 here - the child needs neither, and
 * passing an empty pipe would make it wait for a payload that never arrives.
 *
 * The environment is inherited as-is rather than scrubbed by
 * buildChildEnvironment(). That function exists to strip DOTENV_* overrides so a
 * vault-launched process cannot be redirected at a different file; with the
 * plaintext path the file IS the source, so there is nothing to protect it from.
 */
async function runChildDirectly(targetPath, targetArguments) {
  let child;
  try {
    child = spawn(process.execPath, [targetPath, ...targetArguments], {
      cwd: PROJECT_ROOT,
      shell: false,
      stdio: 'inherit',
      windowsHide: false,
    });
  } catch {
    throw new SafeLaunchError('The requested command could not be started.');
  }

  return new Promise((resolve) => {
    child.once('error', () => resolve(1));
    child.once('exit', (code, signal) => {
      // A signalled exit has no numeric code. Report failure rather than success.
      if (signal) return resolve(1);
      resolve(typeof code === 'number' ? code : 1);
    });
  });
}

/**
 * Spawn the keyless 503 page, for when the key store is unreachable.
 *
 * Deliberately NOT routed through resolveProjectEntryPoint / assertEntryPointScope
 * / runChild. That machinery exists to control which scripts may receive VAULT
 * CONTENTS over fd 3, and this child receives none: no pipe is opened, no preload
 * is injected, and the only arguments are a port number and an error string. Adding
 * it to ENTRY_POINT_SCOPES would be claiming it needs an authority it must never
 * have.
 *
 * The environment is passed through unscrubbed for the same reason the plaintext
 * path does: there is no secret in this process to protect it from. The
 * reconstructed key does not exist here - that is the whole situation.
 */
async function runMaintenanceServer(port, reason) {
  const script = path.join(PROJECT_ROOT, 'scripts', 'maintenance-server.js');
  if (!pathState(script).regular) {
    throw new SafeLaunchError(
      'MAINTENANCE_PAGE_ON_KEYSTORE_FAILURE is on but scripts/maintenance-server.js is missing.'
    );
  }

  let child;
  try {
    child = spawn(
      process.execPath,
      [script, '--port', String(Number(port) || 3000), '--reason', String(reason || '')],
      { cwd: PROJECT_ROOT, shell: false, stdio: 'inherit', windowsHide: false }
    );
  } catch {
    throw new SafeLaunchError('The maintenance page could not be started.');
  }

  return new Promise((resolve) => {
    child.once('error', () => resolve(1));
    child.once('exit', (code, signal) => {
      if (signal) return resolve(1);
      /* Non-zero even on a clean exit. The application did not run, and a launcher
       * that reported success here would make a monitored restart loop look like a
       * healthy service. */
      resolve(typeof code === 'number' && code !== 0 ? code : 1);
    });
  });
}

async function runChild(targetPath, targetArguments, pipePayload) {
  let child;
  try {
    child = spawn(
      process.execPath,
      ['--require', PRELOAD_PATH, targetPath, ...targetArguments],
      {
        cwd: PROJECT_ROOT,
        env: buildChildEnvironment(),
        shell: false,
        stdio: ['inherit', 'inherit', 'inherit', 'pipe'],
        windowsHide: false,
      }
    );
  } catch {
    pipePayload.fill(0);
    throw new SafeLaunchError('The requested command could not be started.');
  }

  let pipeError = null;
  const configPipe = child.stdio[PIPE_FD];
  configPipe.once('error', (error) => {
    pipeError = error;
  });
  configPipe.end(pipePayload, () => {
    pipePayload.fill(0);
  });

  // On POSIX, a signal sent only to the launcher must be forwarded so the
  // server can close HTTP/MySQL cleanly. On Windows, child.kill('SIGINT') and
  // child.kill('SIGTERM') are forceful TerminateProcess operations rather than
  // catchable signals. Console Ctrl+C is already delivered to both processes in
  // their shared console, so forwarding there would interrupt graceful shutdown.
  const forwardedSignals =
    process.platform === 'win32' ? [] : ['SIGINT', 'SIGTERM', 'SIGHUP'];
  const signalHandlers = new Map();
  let terminationTimer = null;
  let receivedSignal = null;
  for (const signal of forwardedSignals) {
    const handler = () => {
      if (receivedSignal) return;
      receivedSignal = signal;
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill(signal);
        } catch {
          // The close/error handlers below remain authoritative.
        }
        terminationTimer = setTimeout(() => {
          if (child.exitCode === null && child.signalCode === null) {
            try {
              child.kill('SIGKILL');
            } catch {
              // A concurrent child exit is harmless.
            }
          }
        }, 10_000);
      }
    };
    signalHandlers.set(signal, handler);
    process.once(signal, handler);
  }

  const result = await new Promise((resolve, reject) => {
    let settled = false;
    child.once('error', () => {
      if (settled) return;
      settled = true;
      reject(new SafeLaunchError('The requested command could not be started.'));
    });
    child.once('close', (code, signal) => {
      if (settled) return;
      settled = true;
      resolve({ code, signal });
    });
  }).finally(() => {
    if (terminationTimer) clearTimeout(terminationTimer);
    for (const [signal, handler] of signalHandlers) {
      process.removeListener(signal, handler);
    }
    pipePayload.fill(0);
  });

  if (pipeError && pipeError.code !== 'EPIPE') {
    throw new SafeLaunchError('Secure configuration transfer failed.');
  }
  if (receivedSignal) {
    const signalExit = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };
    return signalExit[receivedSignal] || 1;
  }
  return result.code === null ? 1 : result.code;
}

async function main() {
  const parsed = parseLauncherArguments(process.argv.slice(2));
  if (parsed.help) {
    console.log(
      'Usage: node scripts/vault-run.js [--admin] -- <project-script> [arguments]\n' +
        'The vault password is requested in a hidden local terminal prompt.'
    );
    return 0;
  }

  const targetPath = resolveProjectEntryPoint(parsed.target);
  assertEntryPointScope(targetPath, parsed.admin);

  /* ===========================================================================
   *  NO VAULT SEALED? RUN FROM THE PLAINTEXT .env INSTEAD OF REFUSING.
   * ===========================================================================
   * Every npm script in this project routes through this launcher, so before this
   * branch existed a project without a sealed vault could not run ANY of them -
   * not the server, not db:show, not audit:verify. That is correct fail-closed
   * behaviour for a project that has committed to the vault, and wrong for one
   * whose owner has decided the master key stays in .env.
   *
   * The order of the checks is the whole design:
   *
   *   * A vault present  -> always wins. Nothing below runs, so sealing later
   *     needs no change to any script; the stronger path simply takes over.
   *   * A MIGRATION MARKER present -> falls through to assertSafeVaultState(),
   *     which keeps refusing. A half-finished migration is genuinely unsafe to
   *     launch from either source, because it is ambiguous which one is
   *     authoritative, and this fallback must not paper over that.
   *   * Neither, but .env present -> run directly.
   *   * Nothing at all -> fall through and get the existing clear error.
   *
   * So this widens what is allowed by exactly one state - "no vault, plain .env" -
   * and leaves every other refusal intact.
   */
  if (
    !pathState(APP_VAULT_PATH).exists &&
    !pathState(MIGRATION_MARKER_PATH).exists &&
    pathState(LEGACY_APP_PATH).regular
  ) {
    /* ===========================================================================
     *  THE SPLIT KEY STORE
     * ===========================================================================
     * When .env configures two key-share stores, the master key is not in .env and
     * is not on disk anywhere. It has to be rebuilt from two databases before the
     * application can start - and rebuilding it is asynchronous, while
     * src/config.js is synchronous and builds its key ring at module load.
     *
     * That mismatch is why the work happens HERE, in the launcher, rather than in
     * config.js. The key is reconstructed in this process and handed to the child
     * through the same authenticated in-memory pipe the vault path uses. So it
     * reaches the application exactly as the vault would deliver it:
     *
     *   * never written to a file
     *   * never placed in process.env, where a crash reporter or a child process
     *     would pick it up
     *   * never passed as an argument, where the process list would show it
     *
     * If either store is unreachable the launcher fails and the server never opens
     * its port. That is the correct behaviour: a half-available key store cannot
     * produce a key, and starting without one would mean writing rows under a key
     * that does not exist.
     */
    const legacyApp = readLegacyEnvFile(LEGACY_APP_PATH);
    if (legacyApp.SHARE_A_USER && legacyApp.SHARE_B_USER) {
      return runWithSplitKeyStore(targetPath, parsed, legacyApp);
    }

    return runChildDirectly(targetPath, parsed.targetArguments);
  }

  const migrationMarker = assertSafeVaultState(parsed.admin);

  let password;
  let appEnvelope;
  let adminEnvelope;
  let pipePayload;
  try {
    password = await promptSecret({
      prompt: '  Vault password (input hidden): ',
      minBytes: 1,
      maxBytes: MAX_PASSWORD_BYTES,
    });

    try {
      appEnvelope = readExactRegularFile(APP_VAULT_PATH, MAX_ENVELOPE_BYTES);
      const app = openPayload(appEnvelope, 'app', password);
      if (migrationMarker) {
        assertSha256Commitment(
          appEnvelope,
          migrationMarker.appVaultSha256,
          'The application vault generation'
        );
        adminEnvelope = readExactRegularFile(
          ADMIN_VAULT_PATH,
          MAX_ENVELOPE_BYTES
        );
        assertSha256Commitment(
          adminEnvelope,
          migrationMarker.adminVaultSha256,
          'The administrator vault generation'
        );
        assertPendingSourcesMatch(migrationMarker, app.ENCRYPTION_KEY);
      }
      let admin = null;
      if (parsed.admin) {
        if (!adminEnvelope) {
          adminEnvelope = readExactRegularFile(
            ADMIN_VAULT_PATH,
            MAX_ENVELOPE_BYTES
          );
        }
        admin = openPayload(adminEnvelope, 'admin', password);
      }
      pipePayload = encodePipePayload(app, admin);
    } catch {
      throw new SafeLaunchError(
        'Vault unlock failed. The password is incorrect or a vault is invalid.'
      );
    }

    // The password and encrypted file buffers are no longer needed once the
    // authenticated message has been constructed.
    password.fill(0);
    password = null;
    appEnvelope.fill(0);
    appEnvelope = null;
    if (adminEnvelope) {
      adminEnvelope.fill(0);
      adminEnvelope = null;
    }

    const exitCode = await runChild(
      targetPath,
      parsed.targetArguments,
      pipePayload
    );
    pipePayload = null;
    return exitCode;
  } finally {
    if (password) password.fill(0);
    if (appEnvelope) appEnvelope.fill(0);
    if (adminEnvelope) adminEnvelope.fill(0);
    if (pipePayload) pipePayload.fill(0);
  }
}

main()
  .then((exitCode) => {
    process.exitCode = exitCode;
  })
  .catch((error) => {
    const message =
      error instanceof SafeLaunchError
        ? error.message
        : 'Secure launch failed for an internal reason.';
    console.error(`\n  SECURE LAUNCH FAILED  ${message}\n`);
    process.exitCode = 1;
  });
