#!/usr/bin/env node

'use strict';

const assert = require('node:assert/strict');
const fsp = require('node:fs/promises');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const SOURCE_ROOT = path.resolve(__dirname, '..');
const TEMP_PREFIX = 'cv-vault-migration-test-';

async function copyFile(relativePath, tempRoot) {
  const destination = path.join(tempRoot, relativePath);
  await fsp.mkdir(path.dirname(destination), { recursive: true });
  await fsp.copyFile(path.join(SOURCE_ROOT, relativePath), destination);
}

function markerForSources(files, appText, adminText, keyHex = '44'.repeat(32)) {
  const app = Buffer.from(appText, 'utf8');
  const admin = Buffer.from(adminText, 'utf8');
  const masterKey = Buffer.from(keyHex, 'hex');
  try {
    return files.newMigrationMarker({
      appSourceHmac: files.sourceHmacHex(masterKey, 'app', app),
      adminSourceHmac: files.sourceHmacHex(masterKey, 'admin', admin),
      masterKeySha256: files.sha256Hex(masterKey),
    });
  } finally {
    app.fill(0);
    admin.fill(0);
    masterKey.fill(0);
  }
}

async function main() {
  const tempRoot = await fsp.mkdtemp(path.join(os.tmpdir(), TEMP_PREFIX));
  if (
    path.dirname(tempRoot) !== path.resolve(os.tmpdir()) ||
    !path.basename(tempRoot).startsWith(TEMP_PREFIX)
  ) {
    throw new Error('Temporary test root failed its safety validation.');
  }

  let password;
  let appEnvelope;
  let adminEnvelope;
  let replacement;
  let markerBytes;
  let pendingAppExpected;
  let pendingAdminExpected;
  let workflowPassword;
  let workflowAppEnvelope;
  let workflowMarkerBytes;
  try {
    await Promise.all([
      copyFile('scripts/lib/vault-files.js', tempRoot),
      copyFile('scripts/lib/vault-envelope.js', tempRoot),
    ]);

    // Let the copied vault-files module resolve the project's existing dotenv
    // dependency without copying node_modules or any project data.
    process.env.NODE_PATH = path.join(SOURCE_ROOT, 'node_modules');
    Module._initPaths();

    const appText = [
      'NODE_ENV=development',
      'PORT=3000',
      'DB_HOST=127.0.0.1',
      'DB_PORT=3307',
      'DB_USER=cv_app',
      'DB_PASSWORD=synthetic-app-password',
      'DB_NAME=cv_vault_test',
      `ENCRYPTION_KEY=${'44'.repeat(32)}`,
      'ENCRYPTION_ENABLED=true',
      'AUTHORIZED_USERS=',
      '',
    ].join('\n');
    const adminText = [
      'DB_ADMIN_USER=synthetic_admin',
      'DB_ADMIN_PASSWORD=synthetic-admin-password',
      '',
    ].join('\n');
    await fsp.writeFile(path.join(tempRoot, '.env'), appText, { mode: 0o600 });
    await fsp.writeFile(path.join(tempRoot, '.env.admin'), adminText, { mode: 0o600 });

    const files = require(path.join(tempRoot, 'scripts', 'lib', 'vault-files.js'));
    const vault = require(path.join(tempRoot, 'scripts', 'lib', 'vault-envelope.js'));

    let releaseOperationLock;
    let signalOperationLock;
    const operationLockEntered = new Promise((resolve) => {
      signalOperationLock = resolve;
    });
    const heldOperation = files.withMigrationOperationLock(
      () =>
        new Promise((resolve) => {
          releaseOperationLock = resolve;
          signalOperationLock();
        })
    );
    await operationLockEntered;
    await assert.rejects(
      files.withMigrationOperationLock(async () => {}),
      /already in progress/
    );
    releaseOperationLock();
    await heldOperation;

    await fsp.writeFile(
      files.MIGRATION_OPERATION_LOCK_PATH,
      JSON.stringify({
        pid: 2147483647,
        createdAt: new Date(Date.now() - 60_000).toISOString(),
      }) + '\n'
    );
    assert.equal(await files.withMigrationOperationLock(async () => 42), 42);

    const appBytes = await files.readExactRegularFile(files.LEGACY_APP_PATH);
    const adminBytes = await files.readExactRegularFile(files.LEGACY_ADMIN_PATH);
    const appValues = files.parseLegacyEnv(appBytes, 'app', vault.validatePayload);
    const adminValues = files.parseLegacyEnv(adminBytes, 'admin', vault.validatePayload);
    appBytes.fill(0);
    adminBytes.fill(0);

    password = Buffer.from('synthetic-vault-test-password');
    appEnvelope = vault.sealPayload('app', appValues, password);
    adminEnvelope = vault.sealPayload('admin', adminValues, password);
    assert.equal(appEnvelope.includes(Buffer.from('synthetic-app-password')), false);
    assert.equal(adminEnvelope.includes(Buffer.from('synthetic-admin-password')), false);

    let marker = markerForSources(files, appText, adminText);
    markerBytes = await files.createMigrationMarker(marker);
    assert.equal(
      markerBytes.includes(Buffer.from('synthetic-app-password')),
      false
    );
    assert.equal(
      markerBytes.includes(Buffer.from('synthetic-admin-password')),
      false
    );
    await files.createPrivateFileAtomically(files.APP_VAULT_PATH, appEnvelope);
    await files.createPrivateFileAtomically(files.ADMIN_VAULT_PATH, adminEnvelope);
    assert.equal(
      files.equalValues(
        appValues,
        vault.openPayload(await fsp.readFile(files.APP_VAULT_PATH), 'app', password)
      ),
      true
    );
    assert.equal(
      files.equalValues(
        adminValues,
        vault.openPayload(await fsp.readFile(files.ADMIN_VAULT_PATH), 'admin', password)
      ),
      true
    );

    // Exercise cooperative-lock, identity-rechecked publication with fresh ciphertext.
    const current = await fsp.readFile(files.APP_VAULT_PATH);
    replacement = vault.sealPayload('app', appValues, password);
    await files.replacePrivateFileAtomically(files.APP_VAULT_PATH, replacement, current);
    await assert.rejects(
      files.replacePrivateFileAtomically(files.APP_VAULT_PATH, appEnvelope, current),
      /changed during the update/
    );
    current.fill(0);

    const validationMarker = Object.freeze({
      ...marker,
      state: 'validation-pending',
      appVaultSha256: files.sha256Hex(replacement),
      adminVaultSha256: files.sha256Hex(adminEnvelope),
    });
    const validationBytes = await files.replaceMigrationMarker(
      validationMarker,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = validationBytes;
    marker = validationMarker;

    const adminStageBytes = await files.readExactRegularFile(files.LEGACY_ADMIN_PATH);
    const appStageBytes = await files.readExactRegularFile(files.LEGACY_APP_PATH);
    try {
      // Simulate a crash after exclusive hard-link publication but before the
      // original name is removed; staging must recognize and resume that inode.
      await fsp.link(
        files.LEGACY_ADMIN_PATH,
        files.PENDING_DELETE_ADMIN_PATH
      );
      await files.stageLegacyForDeletion(
        files.LEGACY_ADMIN_PATH,
        adminStageBytes
      );
      await files.stageLegacyForDeletion(files.LEGACY_APP_PATH, appStageBytes);
    } finally {
      adminStageBytes.fill(0);
      appStageBytes.fill(0);
    }
    assert.equal(fs.existsSync(files.LEGACY_APP_PATH), false);
    assert.equal(fs.existsSync(files.LEGACY_ADMIN_PATH), false);

    const pendingApp = await files.readExactRegularFile(
      files.PENDING_DELETE_APP_PATH
    );
    const pendingAdmin = await files.readExactRegularFile(
      files.PENDING_DELETE_ADMIN_PATH
    );
    pendingAppExpected = Buffer.from(pendingApp);
    pendingAdminExpected = Buffer.from(pendingAdmin);
    try {
      assert.equal(
        files.equalValues(
          appValues,
          files.parseLegacyEnv(pendingApp, 'app', vault.validatePayload)
        ),
        true
      );
      assert.equal(
        files.equalValues(
          adminValues,
          files.parseLegacyEnv(pendingAdmin, 'admin', vault.validatePayload)
        ),
        true
      );
    } finally {
      pendingApp.fill(0);
      pendingAdmin.fill(0);
    }

    // Simulate a crash after the first deletion. The remaining fixed pending
    // path plus authenticated vault is sufficient for a safe resume.
    const adminAuthorized = Object.freeze({
      ...marker,
      admin: 'delete-authorized',
    });
    let nextMarkerBytes = await files.replaceMigrationMarker(
      adminAuthorized,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = nextMarkerBytes;
    marker = adminAuthorized;
    await files.unlinkExactPendingFile(
      files.PENDING_DELETE_ADMIN_PATH,
      pendingAdminExpected
    );
    assert.equal(fs.existsSync(files.MIGRATION_MARKER_PATH), true);
    assert.equal(fs.existsSync(files.PENDING_DELETE_APP_PATH), true);

    // Simulate recovery after unlink but before the durable state advances.
    let recovered = await files.readMigrationMarker();
    assert.equal(recovered.marker.admin, 'delete-authorized');
    recovered.bytes.fill(0);
    const adminDeleted = Object.freeze({ ...marker, admin: 'deleted' });
    nextMarkerBytes = await files.replaceMigrationMarker(
      adminDeleted,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = nextMarkerBytes;
    marker = adminDeleted;

    const appAuthorized = Object.freeze({ ...marker, app: 'delete-authorized' });
    nextMarkerBytes = await files.replaceMigrationMarker(
      appAuthorized,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = nextMarkerBytes;
    marker = appAuthorized;
    await files.unlinkExactPendingFile(
      files.PENDING_DELETE_APP_PATH,
      pendingAppExpected
    );
    const bothDeleted = Object.freeze({ ...marker, app: 'deleted' });
    nextMarkerBytes = await files.replaceMigrationMarker(
      bothDeleted,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = nextMarkerBytes;
    marker = bothDeleted;
    recovered = await files.readMigrationMarker();
    assert.equal(recovered.marker.app, 'deleted');
    assert.equal(recovered.marker.admin, 'deleted');
    recovered.bytes.fill(0);
    await files.unlinkExactMigrationArtifact(
      files.MIGRATION_MARKER_PATH,
      markerBytes
    );
    markerBytes.fill(0);
    markerBytes = null;

    assert.equal(fs.existsSync(files.LEGACY_APP_PATH), false);
    assert.equal(fs.existsSync(files.LEGACY_ADMIN_PATH), false);
    assert.equal(fs.existsSync(files.MIGRATION_MARKER_PATH), false);
    assert.equal(
      files.equalValues(
        appValues,
        vault.openPayload(await fsp.readFile(files.APP_VAULT_PATH), 'app', password)
      ),
      true
    );

    // Exercise the real seal/check/cutover entry points in a second isolated
    // project root. The injected prompt returns synthetic bytes directly; the
    // production CLI still accepts passwords only through its real TTY prompt.
    const workflowRoot = path.join(tempRoot, 'workflow');
    await Promise.all([
      copyFile('scripts/lib/vault-files.js', workflowRoot),
      copyFile('scripts/lib/vault-envelope.js', workflowRoot),
      copyFile('scripts/lib/secret-prompt.js', workflowRoot),
      copyFile('scripts/vault-seal.js', workflowRoot),
      copyFile('scripts/vault-check.js', workflowRoot),
      copyFile('scripts/vault-cutover.js', workflowRoot),
      copyFile('src/crypto.js', workflowRoot),
    ]);
    await fsp.writeFile(path.join(workflowRoot, '.env'), appText, { mode: 0o600 });
    await fsp.writeFile(path.join(workflowRoot, '.env.admin'), adminText, {
      mode: 0o600,
    });

    const workflowFiles = require(path.join(
      workflowRoot,
      'scripts',
      'lib',
      'vault-files.js'
    ));
    const workflowVault = require(path.join(
      workflowRoot,
      'scripts',
      'lib',
      'vault-envelope.js'
    ));
    const workflowSeal = require(path.join(workflowRoot, 'scripts', 'vault-seal.js'));
    const workflowCheck = require(path.join(workflowRoot, 'scripts', 'vault-check.js'));
    const workflowCutover = require(path.join(
      workflowRoot,
      'scripts',
      'vault-cutover.js'
    ));
    workflowPassword = Buffer.from('synthetic-workflow-vault-password');
    const syntheticPrompt = async () => Buffer.from(workflowPassword);
    const changedKeyText = appText.replace('44'.repeat(32), '55'.repeat(32));

    // Marker-only crash recovery.
    workflowMarkerBytes = await workflowFiles.createMigrationMarker(
      markerForSources(workflowFiles, appText, adminText)
    );
    workflowMarkerBytes.fill(0);
    workflowMarkerBytes = null;
    await fsp.writeFile(path.join(workflowRoot, '.env'), changedKeyText, {
      mode: 0o600,
    });
    await assert.rejects(
      workflowSeal.main({ argv: [], promptSecret: syntheticPrompt }),
      /ENCRYPTION_KEY changed/
    );
    await assert.rejects(
      workflowSeal.main({ argv: ['--abort'], promptSecret: syntheticPrompt }),
      /differs from the migration marker/
    );
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), false);
    await fsp.writeFile(path.join(workflowRoot, '.env'), appText, { mode: 0o600 });

    await workflowSeal.main({ argv: [], promptSecret: syntheticPrompt });
    let workflowMarker = await workflowFiles.readMigrationMarker();
    assert.equal(workflowMarker.marker.state, 'validation-pending');
    workflowMarker.bytes.fill(0);
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), true);
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), true);

    await fsp.writeFile(path.join(workflowRoot, '.env'), changedKeyText, {
      mode: 0o600,
    });
    await assert.rejects(
      workflowSeal.main({ argv: ['--abort'], promptSecret: syntheticPrompt }),
      /ENCRYPTION_KEY differs/
    );
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), true);
    await fsp.writeFile(path.join(workflowRoot, '.env'), appText, { mode: 0o600 });

    await workflowSeal.main({ argv: ['--abort'], promptSecret: syntheticPrompt });
    assert.equal(fs.existsSync(workflowFiles.MIGRATION_MARKER_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), false);

    // One-vault crash recovery.
    workflowMarkerBytes = await workflowFiles.createMigrationMarker(
      markerForSources(workflowFiles, appText, adminText)
    );
    workflowMarkerBytes.fill(0);
    workflowMarkerBytes = null;
    workflowAppEnvelope = workflowVault.sealPayload(
      'app',
      appValues,
      workflowPassword
    );
    await workflowFiles.createPrivateFileAtomically(
      workflowFiles.APP_VAULT_PATH,
      workflowAppEnvelope
    );
    await workflowSeal.main({ argv: [], promptSecret: syntheticPrompt });
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), true);
    workflowMarker = await workflowFiles.readMigrationMarker();
    assert.equal(workflowMarker.marker.state, 'validation-pending');
    workflowMarker.bytes.fill(0);

    await assert.doesNotReject(
      workflowCheck.main({ argv: [], promptSecret: syntheticPrompt })
    );

    // Simulate a crash after both exact plaintext generations were deleted but
    // before the final marker unlink. A different, correctly authenticated vault
    // pair under the same password and data master key must not be accepted.
    for (const [originalPath, pendingPath] of [
      [
        workflowFiles.LEGACY_ADMIN_PATH,
        workflowFiles.PENDING_DELETE_ADMIN_PATH,
      ],
      [workflowFiles.LEGACY_APP_PATH, workflowFiles.PENDING_DELETE_APP_PATH],
    ]) {
      const sourceBytes = await workflowFiles.readExactRegularFile(originalPath);
      try {
        await workflowFiles.stageLegacyForDeletion(originalPath, sourceBytes);
        await workflowFiles.unlinkExactPendingFile(pendingPath, sourceBytes);
      } finally {
        sourceBytes.fill(0);
      }
    }
    const preDeletedMarker = await workflowFiles.readMigrationMarker();
    const deletedMarker = Object.freeze({
      ...preDeletedMarker.marker,
      app: 'deleted',
      admin: 'deleted',
    });
    const deletedMarkerBytes = await workflowFiles.replaceMigrationMarker(
      deletedMarker,
      preDeletedMarker.bytes
    );
    preDeletedMarker.bytes.fill(0);
    deletedMarkerBytes.fill(0);

    const correctAppVault = await workflowFiles.readExactBinaryFile(
      workflowFiles.APP_VAULT_PATH,
      vault.MAX_ENVELOPE_BYTES
    );
    const correctAdminVault = await workflowFiles.readExactBinaryFile(
      workflowFiles.ADMIN_VAULT_PATH,
      vault.MAX_ENVELOPE_BYTES
    );
    const differentApp = Object.assign(Object.create(null), appValues, {
      DB_PASSWORD: 'different-synthetic-app-password',
    });
    const differentAdmin = Object.assign(Object.create(null), adminValues, {
      DB_ADMIN_PASSWORD: 'different-synthetic-admin-password',
    });
    const differentAppVault = workflowVault.sealPayload(
      'app',
      differentApp,
      workflowPassword
    );
    const differentAdminVault = workflowVault.sealPayload(
      'admin',
      differentAdmin,
      workflowPassword
    );
    try {
      await workflowFiles.replacePrivateFileAtomically(
        workflowFiles.APP_VAULT_PATH,
        differentAppVault,
        correctAppVault
      );
      await workflowFiles.replacePrivateFileAtomically(
        workflowFiles.ADMIN_VAULT_PATH,
        differentAdminVault,
        correctAdminVault
      );
      await assert.rejects(
        workflowCheck.main({ argv: [], promptSecret: syntheticPrompt }),
        /vault generation does not match/
      );
      await assert.rejects(
        workflowCutover.main({ argv: [], promptSecret: syntheticPrompt }),
        /vault generation does not match/
      );
    } finally {
      await workflowFiles.replacePrivateFileAtomically(
        workflowFiles.APP_VAULT_PATH,
        correctAppVault,
        differentAppVault
      );
      await workflowFiles.replacePrivateFileAtomically(
        workflowFiles.ADMIN_VAULT_PATH,
        correctAdminVault,
        differentAdminVault
      );
      correctAppVault.fill(0);
      correctAdminVault.fill(0);
      differentAppVault.fill(0);
      differentAdminVault.fill(0);
    }

    await assert.doesNotReject(
      workflowCheck.main({ argv: [], promptSecret: syntheticPrompt })
    );
    await workflowCutover.main({ argv: [], promptSecret: syntheticPrompt });
    assert.equal(fs.existsSync(workflowFiles.LEGACY_APP_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.LEGACY_ADMIN_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.PENDING_DELETE_APP_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.PENDING_DELETE_ADMIN_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.MIGRATION_MARKER_PATH), false);
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), true);
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), true);

    // Recreated plaintext without a pre-cutover marker must never authorize
    // deletion of the only completed vault pair.
    await fsp.writeFile(path.join(workflowRoot, '.env'), changedKeyText, {
      mode: 0o600,
    });
    await fsp.writeFile(path.join(workflowRoot, '.env.admin'), adminText, {
      mode: 0o600,
    });
    await assert.rejects(
      workflowSeal.main({ argv: ['--abort'], promptSecret: syntheticPrompt }),
      /No pre-cutover migration marker/
    );
    assert.equal(fs.existsSync(workflowFiles.APP_VAULT_PATH), true);
    assert.equal(fs.existsSync(workflowFiles.ADMIN_VAULT_PATH), true);

    const residue = (await fsp.readdir(tempRoot)).filter(
      (name) => name.endsWith('.tmp') || name.endsWith('.lock')
    );
    assert.deepEqual(residue, []);
    console.log('Vault migration/atomic-publication tests passed.');
  } finally {
    if (password) password.fill(0);
    if (appEnvelope) appEnvelope.fill(0);
    if (adminEnvelope) adminEnvelope.fill(0);
    if (replacement) replacement.fill(0);
    if (markerBytes) markerBytes.fill(0);
    if (pendingAppExpected) pendingAppExpected.fill(0);
    if (pendingAdminExpected) pendingAdminExpected.fill(0);
    if (workflowPassword) workflowPassword.fill(0);
    if (workflowAppEnvelope) workflowAppEnvelope.fill(0);
    if (workflowMarkerBytes) workflowMarkerBytes.fill(0);
    await fsp.rm(tempRoot, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(`Vault migration test failed: ${error.message}`);
  process.exitCode = 1;
});
