'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const dotenv = require('dotenv');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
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
const MIGRATION_OPERATION_LOCK_PATH = path.join(
  PROJECT_ROOT,
  '.vault-migration-operation.lock'
);
const MAX_LEGACY_BYTES = 128 * 1024;
const MAX_MARKER_BYTES = 4096;
const MIGRATION_SCHEMA = 'cv-collector/vault-migration/4';
const MIGRATION_STATES = new Set(['sealing', 'validation-pending']);
const SOURCE_STATES = new Set(['original', 'delete-authorized', 'deleted']);
const LOCK_STALE_GRACE_MS = 30_000;

function sameFileIdentity(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.size === right.size &&
    left.birthtimeMs === right.birthtimeMs
  );
}

function displayPath(targetPath) {
  const relative = path.relative(PROJECT_ROOT, targetPath);
  return relative && !relative.startsWith('..') ? relative : targetPath;
}

function hardenPrivateFile(targetPath) {
  if (process.platform !== 'win32') {
    fs.chmodSync(targetPath, 0o600);
    return;
  }

  let account;
  try {
    account = execFileSync('whoami.exe', [], {
      encoding: 'utf8',
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    throw new Error('Could not identify the current Windows account for vault ACLs.');
  }
  if (!account || /[\r\n:]/.test(account)) {
    throw new Error('The current Windows account name is not safe for an ACL update.');
  }

  try {
    execFileSync(
      'icacls.exe',
      [
        targetPath,
        '/inheritance:r',
        '/grant:r',
        `${account}:(F)`,
        '*S-1-5-18:(F)',
      ],
      {
        windowsHide: true,
        stdio: 'ignore',
      }
    );
  } catch {
    throw new Error('Could not restrict the encrypted vault file ACL.');
  }
}

async function pathExists(targetPath) {
  try {
    await fsp.lstat(targetPath);
    return true;
  } catch (err) {
    if (err.code === 'ENOENT') return false;
    throw err;
  }
}

async function syncProjectDirectory() {
  let handle;
  try {
    // A directory-entry update is not ordered durably by fsyncing only the
    // affected file. POSIX accepts a read-only directory descriptor. On
    // Windows, Node opens directories with backup semantics, but
    // FlushFileBuffers requires GENERIC_WRITE; opening as r+ supplies that
    // access without requiring administrator privileges.
    handle = await fsp.open(PROJECT_ROOT, process.platform === 'win32' ? 'r+' : 'r');
    const stat = await handle.stat();
    if (!stat.isDirectory()) {
      throw new Error('The project root changed into a non-directory.');
    }
    await handle.sync();
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

async function readExactRegularFile(
  targetPath,
  maxBytes = MAX_LEGACY_BYTES,
  options = {}
) {
  const resolved = path.resolve(targetPath);
  if (path.dirname(resolved) !== PROJECT_ROOT) {
    throw new Error('Refusing to read a secret outside the project root.');
  }

  let initialStat;
  let handle;
  let bytes;
  try {
    initialStat = await fsp.lstat(resolved);
  } catch (err) {
    if (err.code === 'ENOENT') {
      throw new Error(`Required local secret file ${displayPath(resolved)} does not exist.`);
    }
    throw err;
  }

  if (!initialStat.isFile() || initialStat.isSymbolicLink()) {
    throw new Error(`${displayPath(resolved)} must be a regular file, not a link or directory.`);
  }
  if (initialStat.size > maxBytes) {
    throw new Error(`${displayPath(resolved)} exceeds the ${maxBytes}-byte safety limit.`);
  }

  try {
    handle = await fsp.open(resolved, 'r');
    const openedStat = await handle.stat();
    if (!openedStat.isFile() || openedStat.size > maxBytes) {
      throw new Error(`${displayPath(resolved)} changed while it was being opened.`);
    }
    bytes = await handle.readFile();
    const currentStat = await fsp.lstat(resolved);
    if (
      currentStat.isSymbolicLink() ||
      !currentStat.isFile() ||
      !sameFileIdentity(initialStat, openedStat) ||
      !sameFileIdentity(openedStat, currentStat) ||
      bytes.length !== openedStat.size ||
      bytes.length > maxBytes
    ) {
      throw new Error(`${displayPath(resolved)} changed while it was being read.`);
    }
    if (!options.allowNul && bytes.includes(0)) {
      throw new Error(`${displayPath(resolved)} contains a NUL byte and cannot be migrated.`);
    }
    return bytes;
  } catch (error) {
    if (bytes) bytes.fill(0);
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

async function readExactBinaryFile(targetPath, maxBytes) {
  return readExactRegularFile(targetPath, maxBytes, { allowNul: true });
}

function findDuplicateKeys(text, label) {
  const seen = new Map();
  const duplicates = new Set();

  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (!match) continue;
    const key = match[1];
    const folded = key.toUpperCase();
    if (seen.has(folded)) {
      duplicates.add(seen.get(folded));
      duplicates.add(key);
    } else {
      seen.set(folded, key);
    }
  }

  if (duplicates.size) {
    throw new Error(
      `${label} contains duplicate configuration keys: ${[...duplicates].sort().join(', ')}.`
    );
  }
}

function parseLegacyEnv(bytes, kind, validatePayload) {
  const label = kind === 'app' ? '.env' : '.env.admin';
  let text;
  try {
    text = bytes.toString('utf8');
    if (!Buffer.from(text, 'utf8').equals(bytes)) {
      throw new Error(`${label} is not valid UTF-8.`);
    }
    findDuplicateKeys(text, label);

    const parsed = dotenv.parse(bytes);
    const values = Object.create(null);
    for (const [key, value] of Object.entries(parsed)) values[key] = value;
    return validatePayload(kind, values);
  } finally {
    text = null;
  }
}

async function createPrivateFileAtomically(targetPath, contents) {
  const resolved = path.resolve(targetPath);
  if (path.dirname(resolved) !== PROJECT_ROOT) {
    throw new Error('Refusing to write a secret outside the project root.');
  }
  if (!Buffer.isBuffer(contents)) {
    throw new TypeError('Encrypted vault contents must be a Buffer.');
  }

  const tempPath = path.join(
    PROJECT_ROOT,
    `${path.basename(resolved)}.${process.pid}.${crypto.randomBytes(16).toString('hex')}.tmp`
  );

  let handle;
  let linked = false;
  try {
    handle = await fsp.open(tempPath, 'wx', 0o600);
    await handle.writeFile(contents);
    await handle.sync();
    await handle.close();
    handle = null;
    hardenPrivateFile(tempPath);

    // link() is an exclusive, atomic publication step. Unlike rename(), it
    // cannot replace a vault that appeared after our initial checks.
    await fsp.link(tempPath, resolved);
    linked = true;
    await syncProjectDirectory();
  } catch (err) {
    if (err.code === 'EEXIST') {
      throw new Error(`${displayPath(resolved)} already exists; refusing to overwrite it.`);
    }
    throw err;
  } finally {
    if (handle) await handle.close().catch(() => {});
    // Publication has already succeeded if link() returned. A transient cleanup
    // failure must not turn that durable success into an ambiguous caller state.
    // The ignored, ACL-restricted ciphertext temp name is covered by .gitignore.
    await fsp.unlink(tempPath).catch(() => {});
    if (!linked && (await pathExists(resolved))) {
      // A target that predated this call must never be removed.
    }
  }
}

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH' && error.code !== 'EINVAL';
  }
}

async function removeStaleCooperativeLock(lockPath) {
  let stat;
  let bytes;
  try {
    stat = await fsp.lstat(lockPath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024) return false;
    bytes = await readExactRegularFile(lockPath, 1024);
    let owner = null;
    try {
      owner = JSON.parse(bytes.toString('utf8'));
    } catch {
      // An interrupted write is recoverable only after a short grace period.
    }

    const validOwner =
      owner &&
      typeof owner === 'object' &&
      !Array.isArray(owner) &&
      Object.keys(owner).sort().join(',') === 'createdAt,pid' &&
      Number.isSafeInteger(owner.pid) &&
      owner.pid > 0 &&
      owner.pid <= 0x7fffffff &&
      typeof owner.createdAt === 'string' &&
      Number.isFinite(Date.parse(owner.createdAt)) &&
      new Date(owner.createdAt).toISOString() === owner.createdAt;
    // A live PID is never stolen. PID reuse can cause a conservative
    // availability block, but treating a live unrelated process as stale could
    // permit abort and cutover to run concurrently and destroy recovery state.
    if (validOwner && processIsAlive(owner.pid)) return false;
    if (!validOwner && Date.now() - stat.mtimeMs < LOCK_STALE_GRACE_MS) return false;

    await unlinkVerifiedRegularFile(path.resolve(lockPath), bytes);
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return true;
    return false;
  } finally {
    if (bytes) bytes.fill(0);
  }
}

async function acquireCooperativeLock(lockPath) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let handle;
    let bytes;
    let created = false;
    try {
      handle = await fsp.open(lockPath, 'wx', 0o600);
      created = true;
      bytes = Buffer.from(
        JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }) + '\n',
        'utf8'
      );
      await handle.writeFile(bytes);
      await handle.sync();
      hardenPrivateFile(lockPath);
      return { handle, bytes };
    } catch (error) {
      if (handle) await handle.close().catch(() => {});
      if (bytes) bytes.fill(0);
      if (error.code !== 'EEXIST') {
        if (created) await fsp.unlink(lockPath).catch(() => {});
        throw error;
      }
      if (attempt > 0 || !(await removeStaleCooperativeLock(lockPath))) {
        throw new Error('Another vault update is already in progress.');
      }
    }
  }
  throw new Error('Another vault update is already in progress.');
}

async function withMigrationOperationLock(callback) {
  if (typeof callback !== 'function') {
    throw new TypeError('Migration operation lock requires a callback.');
  }
  let lock;
  let lockBytes;
  try {
    ({ handle: lock, bytes: lockBytes } = await acquireCooperativeLock(
      MIGRATION_OPERATION_LOCK_PATH
    ));
    return await callback();
  } finally {
    if (lock) {
      await lock.close().catch(() => {});
      await unlinkVerifiedRegularFile(
        MIGRATION_OPERATION_LOCK_PATH,
        lockBytes
      ).catch(() => {});
    }
    if (lockBytes) lockBytes.fill(0);
  }
}

async function replacePrivateFileAtomically(targetPath, contents, expectedCurrent) {
  const resolved = path.resolve(targetPath);
  if (![APP_VAULT_PATH, ADMIN_VAULT_PATH, MIGRATION_MARKER_PATH].includes(resolved)) {
    throw new Error('Refusing to replace any path outside the vault migration artifacts.');
  }
  if (!Buffer.isBuffer(contents) || !Buffer.isBuffer(expectedCurrent)) {
    throw new TypeError('Vault replacement requires encrypted Buffer inputs.');
  }

  const lockPath = path.join(PROJECT_ROOT, `${path.basename(resolved)}.update.lock`);
  const tempPath = path.join(
    PROJECT_ROOT,
    `${path.basename(resolved)}.${process.pid}.${crypto.randomBytes(16).toString('hex')}.tmp`
  );
  let lock;
  let lockBytes;
  let handle;
  let currentHandle;
  let current;
  let published = false;

  try {
    ({ handle: lock, bytes: lockBytes } = await acquireCooperativeLock(lockPath));

    const stat = await fsp.lstat(resolved);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error(`${displayPath(resolved)} must be a regular file.`);
    }

    handle = await fsp.open(tempPath, 'wx', 0o600);
    await handle.writeFile(contents);
    await handle.sync();
    await handle.close();
    handle = null;
    hardenPrivateFile(tempPath);

    currentHandle = await fsp.open(resolved, 'r');
    try {
      const openedStat = await currentHandle.stat();
      current = await currentHandle.readFile();
      const pathStat = await fsp.lstat(resolved);
      const sameIdentity =
        openedStat.dev === pathStat.dev &&
        openedStat.ino === pathStat.ino &&
        openedStat.size === pathStat.size &&
        openedStat.birthtimeMs === pathStat.birthtimeMs;
      if (
        !openedStat.isFile() ||
        pathStat.isSymbolicLink() ||
        !sameIdentity ||
        !current.equals(expectedCurrent)
      ) {
        throw new Error('The vault changed during the update; refusing to overwrite it.');
      }
    } finally {
      if (current) current.fill(0);
      current = null;
    }
    // Windows will not replace an open destination. The cooperative lock
    // serializes every supported updater; close the verified handle immediately
    // before the atomic rename.
    await currentHandle.close();
    currentHandle = null;

    await fsp.rename(tempPath, resolved);
    published = true;
    if (process.platform !== 'win32') {
      await fsp.chmod(resolved, 0o600);
    }
    await syncProjectDirectory();

    const verified = await fsp.readFile(resolved);
    try {
      if (!verified.equals(contents)) {
        throw new Error('The published vault did not match the verified encrypted candidate.');
      }
    } finally {
      verified.fill(0);
    }
  } finally {
    if (handle) await handle.close().catch(() => {});
    if (currentHandle) await currentHandle.close().catch(() => {});
    if (current) current.fill(0);
    if (!published) {
      await fsp.unlink(tempPath).catch(() => {});
    }
    if (lock) {
      await lock.close().catch(() => {});
      await unlinkVerifiedRegularFile(lockPath, lockBytes).catch(() => {});
    }
    if (lockBytes) lockBytes.fill(0);
  }
}

function validateMigrationMarker(marker) {
  const keys =
    marker && typeof marker === 'object' && !Array.isArray(marker)
      ? Object.keys(marker).sort()
      : [];
  if (
    keys.join(',') !==
      'admin,adminSourceHmac,adminVaultSha256,app,appSourceHmac,appVaultSha256,createdAt,masterKeySha256,schema,state' ||
    marker.schema !== MIGRATION_SCHEMA ||
    !MIGRATION_STATES.has(marker.state) ||
    !SOURCE_STATES.has(marker.app) ||
    !SOURCE_STATES.has(marker.admin) ||
    typeof marker.createdAt !== 'string' ||
    !Number.isFinite(Date.parse(marker.createdAt)) ||
    new Date(marker.createdAt).toISOString() !== marker.createdAt ||
    !/^[0-9a-f]{64}$/.test(marker.appSourceHmac) ||
    !/^[0-9a-f]{64}$/.test(marker.adminSourceHmac) ||
    !/^[0-9a-f]{64}$/.test(marker.masterKeySha256)
  ) {
    throw new Error('The vault migration marker is invalid.');
  }
  if (
    marker.state === 'sealing' &&
    (marker.app !== 'original' ||
      marker.admin !== 'original' ||
      marker.appVaultSha256 !== null ||
      marker.adminVaultSha256 !== null)
  ) {
    throw new Error('The vault migration marker has an impossible sealing state.');
  }
  if (
    marker.state === 'validation-pending' &&
    (!/^[0-9a-f]{64}$/.test(marker.appVaultSha256) ||
      !/^[0-9a-f]{64}$/.test(marker.adminVaultSha256))
  ) {
    throw new Error('The vault migration marker lacks verified vault commitments.');
  }
  return Object.freeze({
    schema: marker.schema,
    state: marker.state,
    createdAt: marker.createdAt,
    app: marker.app,
    admin: marker.admin,
    appSourceHmac: marker.appSourceHmac,
    adminSourceHmac: marker.adminSourceHmac,
    appVaultSha256: marker.appVaultSha256,
    adminVaultSha256: marker.adminVaultSha256,
    masterKeySha256: marker.masterKeySha256,
  });
}

function encodeMigrationMarker(marker) {
  const valid = validateMigrationMarker(marker);
  const body = Buffer.from(
    JSON.stringify(
      {
        schema: valid.schema,
        state: valid.state,
        createdAt: valid.createdAt,
        app: valid.app,
        admin: valid.admin,
        appSourceHmac: valid.appSourceHmac,
        adminSourceHmac: valid.adminSourceHmac,
        appVaultSha256: valid.appVaultSha256,
        adminVaultSha256: valid.adminVaultSha256,
        masterKeySha256: valid.masterKeySha256,
      },
      null,
      2
    ) + '\n',
    'utf8'
  );
  if (body.length > MAX_MARKER_BYTES) {
    body.fill(0);
    throw new Error('The vault migration marker exceeds its safety limit.');
  }
  return body;
}

function sha256Hex(bytes) {
  if (!Buffer.isBuffer(bytes)) {
    throw new TypeError('Migration commitments require Buffer inputs.');
  }
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function matchesSha256Commitment(bytes, expectedHex) {
  if (!Buffer.isBuffer(bytes) || !/^[0-9a-f]{64}$/.test(String(expectedHex))) {
    return false;
  }
  let actual;
  let expected;
  try {
    actual = crypto.createHash('sha256').update(bytes).digest();
    expected = Buffer.from(expectedHex, 'hex');
    return crypto.timingSafeEqual(actual, expected);
  } finally {
    if (actual) actual.fill(0);
    if (expected) expected.fill(0);
  }
}

function sourceHmacHex(masterKey, kind, sourceBytes) {
  if (
    !Buffer.isBuffer(masterKey) ||
    !Buffer.isBuffer(sourceBytes) ||
    !['app', 'admin'].includes(kind)
  ) {
    throw new TypeError('Source commitments require a master-key Buffer, kind and source Buffer.');
  }
  return crypto
    .createHmac('sha256', masterKey)
    .update(`cv-collector:vault-migration:source:${kind}:v1\0`, 'utf8')
    .update(sourceBytes)
    .digest('hex');
}

function matchesSourceHmac(masterKey, kind, sourceBytes, expectedHex) {
  if (!/^[0-9a-f]{64}$/.test(String(expectedHex))) return false;
  let actual;
  let expected;
  try {
    actual = Buffer.from(sourceHmacHex(masterKey, kind, sourceBytes), 'hex');
    expected = Buffer.from(expectedHex, 'hex');
    return crypto.timingSafeEqual(actual, expected);
  } finally {
    if (actual) actual.fill(0);
    if (expected) expected.fill(0);
  }
}

function newMigrationMarker({
  appSourceHmac,
  adminSourceHmac,
  masterKeySha256,
}) {
  return validateMigrationMarker({
    schema: MIGRATION_SCHEMA,
    state: 'sealing',
    createdAt: new Date().toISOString(),
    app: 'original',
    admin: 'original',
    appSourceHmac,
    adminSourceHmac,
    appVaultSha256: null,
    adminVaultSha256: null,
    masterKeySha256,
  });
}

async function readMigrationMarker() {
  const bytes = await readExactRegularFile(MIGRATION_MARKER_PATH, MAX_MARKER_BYTES);
  try {
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new Error('The vault migration marker is invalid.');
    }
    return {
      marker: validateMigrationMarker(parsed),
      bytes,
    };
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
}

async function createMigrationMarker(marker) {
  if (!marker) {
    throw new TypeError('Migration marker commitments are required.');
  }
  const body = encodeMigrationMarker(marker);
  try {
    await createPrivateFileAtomically(MIGRATION_MARKER_PATH, body);
    return Buffer.from(body);
  } finally {
    body.fill(0);
  }
}

async function replaceMigrationMarker(marker, expectedCurrent) {
  const body = encodeMigrationMarker(marker);
  try {
    await replacePrivateFileAtomically(
      MIGRATION_MARKER_PATH,
      body,
      expectedCurrent
    );
    return Buffer.from(body);
  } finally {
    body.fill(0);
  }
}

function equalValues(left, right) {
  const leftKeys = Object.keys(left).sort();
  const rightKeys = Object.keys(right).sort();
  if (leftKeys.length !== rightKeys.length) return false;
  for (let i = 0; i < leftKeys.length; i += 1) {
    const key = leftKeys[i];
    if (key !== rightKeys[i] || left[key] !== right[key]) return false;
  }
  return true;
}

function pendingPathForLegacy(targetPath) {
  const resolved = path.resolve(targetPath);
  if (resolved === LEGACY_APP_PATH) return PENDING_DELETE_APP_PATH;
  if (resolved === LEGACY_ADMIN_PATH) return PENDING_DELETE_ADMIN_PATH;
  throw new Error('Refusing to stage any path other than the two legacy env files.');
}

async function stageLegacyForDeletion(targetPath, expectedBytes) {
  const resolved = path.resolve(targetPath);
  const pendingPath = pendingPathForLegacy(resolved);
  if (!Buffer.isBuffer(expectedBytes)) {
    throw new TypeError('Plaintext staging requires the exact compared bytes.');
  }

  const originalStat = await fsp.lstat(resolved);
  if (!originalStat.isFile() || originalStat.isSymbolicLink()) {
    throw new Error(`${displayPath(resolved)} changed into a link or non-file.`);
  }

  const pendingAlreadyExists = await pathExists(pendingPath);
  if (!pendingAlreadyExists) {
    try {
      // Hard-link publication is exclusive: unlike Windows rename(), it never
      // replaces a pending path that appeared after the precheck. The original
      // name is removed only after both names are proven to identify the same
      // exact bytes, making a crash between link and unlink safely resumable.
      await fsp.link(resolved, pendingPath);
    } catch (error) {
      if (error.code === 'EEXIST') {
        throw new Error(
          `${displayPath(pendingPath)} appeared during staging; refusing to overwrite it.`
        );
      }
      throw error;
    }
  }

  let pendingBytes;
  try {
    pendingBytes = await readExactRegularFile(pendingPath);
    const currentOriginal = await fsp.lstat(resolved);
    const currentPending = await fsp.lstat(pendingPath);
    const sameInode =
      currentOriginal.isFile() &&
      !currentOriginal.isSymbolicLink() &&
      currentPending.isFile() &&
      !currentPending.isSymbolicLink() &&
      currentOriginal.dev === currentPending.dev &&
      currentOriginal.ino === currentPending.ino;
    if (!sameInode || !pendingBytes.equals(expectedBytes)) {
      throw new Error(
        'The plaintext generation changed while it was being staged; deletion remains blocked.'
      );
    }

    // The pending name must reach stable directory metadata before removing the
    // original name. If this barrier fails, deletion is not attempted.
    await syncProjectDirectory();
    await unlinkVerifiedRegularFile(resolved, expectedBytes);
  } catch (error) {
    // Never remove a published pending link on an error. The original unlink
    // may already have succeeded before its directory flush failed; retaining
    // this verified recovery name prevents a cleanup path from deleting the
    // last link to the captured plaintext generation.
    throw error;
  } finally {
    if (pendingBytes) pendingBytes.fill(0);
  }

  if (await pathExists(resolved)) {
    throw new Error(`${displayPath(resolved)} still exists after deletion staging.`);
  }
  const pendingStat = await fsp.lstat(pendingPath);
  if (!pendingStat.isFile() || pendingStat.isSymbolicLink()) {
    throw new Error(`${displayPath(pendingPath)} is not a regular file after staging.`);
  }
  return pendingPath;
}

async function unlinkVerifiedRegularFile(resolved, expectedBytes) {
  if (!Buffer.isBuffer(expectedBytes)) {
    throw new TypeError('Verified deletion requires the exact compared bytes.');
  }

  let handle;
  let actual;
  try {
    const initialStat = await fsp.lstat(resolved);
    if (!initialStat.isFile() || initialStat.isSymbolicLink()) {
      throw new Error(`${displayPath(resolved)} changed into a link or non-file; refusing deletion.`);
    }
    handle = await fsp.open(resolved, 'r');
    const openedStat = await handle.stat();
    actual = await handle.readFile();
    const currentStat = await fsp.lstat(resolved);
    if (
      !openedStat.isFile() ||
      currentStat.isSymbolicLink() ||
      !currentStat.isFile() ||
      !sameFileIdentity(initialStat, openedStat) ||
      !sameFileIdentity(openedStat, currentStat) ||
      !actual.equals(expectedBytes)
    ) {
      throw new Error(
        `${displayPath(resolved)} changed after comparison; refusing deletion.`
      );
    }
  } finally {
    if (actual) actual.fill(0);
    if (handle) await handle.close().catch(() => {});
  }

  // Windows cannot unlink an open file. Supported migration commands are
  // serialized by the marker state; close immediately before deleting the exact
  // verified path. A hostile same-user process can still race this small window.
  await fsp.unlink(resolved);
  await syncProjectDirectory();
  if (fs.existsSync(resolved)) {
    throw new Error(`${displayPath(resolved)} still exists after deletion.`);
  }
}

async function unlinkExactPendingFile(targetPath, expectedBytes) {
  const resolved = path.resolve(targetPath);
  if (![PENDING_DELETE_APP_PATH, PENDING_DELETE_ADMIN_PATH].includes(resolved)) {
    throw new Error('Refusing to delete any path other than a staged legacy env file.');
  }
  await unlinkVerifiedRegularFile(resolved, expectedBytes);
}

async function unlinkExactMigrationArtifact(targetPath, expectedBytes) {
  const resolved = path.resolve(targetPath);
  if (![APP_VAULT_PATH, ADMIN_VAULT_PATH, MIGRATION_MARKER_PATH].includes(resolved)) {
    throw new Error('Refusing to delete any path outside the vault migration artifacts.');
  }
  await unlinkVerifiedRegularFile(resolved, expectedBytes);
}

module.exports = Object.freeze({
  PROJECT_ROOT,
  APP_VAULT_PATH,
  ADMIN_VAULT_PATH,
  LEGACY_APP_PATH,
  LEGACY_ADMIN_PATH,
  PENDING_DELETE_APP_PATH,
  PENDING_DELETE_ADMIN_PATH,
  MIGRATION_MARKER_PATH,
  MIGRATION_OPERATION_LOCK_PATH,
  MAX_LEGACY_BYTES,
  MAX_MARKER_BYTES,
  MIGRATION_SCHEMA,
  displayPath,
  pathExists,
  syncProjectDirectory,
  readExactRegularFile,
  readExactBinaryFile,
  parseLegacyEnv,
  createPrivateFileAtomically,
  withMigrationOperationLock,
  replacePrivateFileAtomically,
  validateMigrationMarker,
  sha256Hex,
  matchesSha256Commitment,
  sourceHmacHex,
  matchesSourceHmac,
  encodeMigrationMarker,
  newMigrationMarker,
  readMigrationMarker,
  createMigrationMarker,
  replaceMigrationMarker,
  equalValues,
  stageLegacyForDeletion,
  unlinkExactPendingFile,
  unlinkExactMigrationArtifact,
});
