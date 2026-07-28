#!/usr/bin/env node

'use strict';

const {
  MAX_PASSWORD_BYTES,
  MAX_ENVELOPE_BYTES,
  validatePayload,
  openPayload,
} = require('./lib/vault-envelope');
const { promptSecret } = require('./lib/secret-prompt');
const {
  APP_VAULT_PATH,
  ADMIN_VAULT_PATH,
  LEGACY_APP_PATH,
  LEGACY_ADMIN_PATH,
  PENDING_DELETE_APP_PATH,
  PENDING_DELETE_ADMIN_PATH,
  MIGRATION_MARKER_PATH,
  pathExists,
  syncProjectDirectory,
  readExactRegularFile,
  readExactBinaryFile,
  parseLegacyEnv,
  matchesSha256Commitment,
  matchesSourceHmac,
  readMigrationMarker,
  replaceMigrationMarker,
  withMigrationOperationLock,
  equalValues,
  stageLegacyForDeletion,
  unlinkExactPendingFile,
  unlinkExactMigrationArtifact,
} = require('./lib/vault-files');

async function sourceState(originalPath, pendingPath, label, durableState) {
  const original = await pathExists(originalPath);
  const pending = await pathExists(pendingPath);
  if (original && pending && durableState !== 'original') {
    throw new Error(`Both active and pending-delete ${label} sources exist; refusing ambiguity.`);
  }

  if (durableState === 'original' && !original && !pending) {
    throw new Error(
      `The ${label} plaintext disappeared before deletion was durably authorized.`
    );
  }
  if (durableState === 'delete-authorized' && original) {
    throw new Error(`The ${label} plaintext reappeared after deletion was authorized.`);
  }
  if (durableState === 'deleted' && (original || pending)) {
    throw new Error(`The ${label} plaintext reappeared after its recorded deletion.`);
  }
  return { original, pending };
}

async function comparePlaintext(
  pathname,
  kind,
  expectedValues,
  expectedSourceHmac,
  masterKey
) {
  const bytes = await readExactRegularFile(pathname);
  try {
    if (!matchesSourceHmac(masterKey, kind, bytes, expectedSourceHmac)) {
      throw new Error(
        `The ${kind} plaintext bytes changed after the migration marker was created.`
      );
    }
    const values = parseLegacyEnv(bytes, kind, validatePayload);
    if (!equalValues(values, expectedValues)) {
      throw new Error(
        `The staged ${kind} plaintext no longer matches its authenticated vault.`
      );
    }
    return bytes;
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
}

async function readVaultPair(password) {
  const appBytes = await readExactBinaryFile(APP_VAULT_PATH, MAX_ENVELOPE_BYTES);
  const adminBytes = await readExactBinaryFile(ADMIN_VAULT_PATH, MAX_ENVELOPE_BYTES);
  try {
    return {
      appBytes: Buffer.from(appBytes),
      adminBytes: Buffer.from(adminBytes),
      app: openPayload(appBytes, 'app', password),
      admin: openPayload(adminBytes, 'admin', password),
    };
  } finally {
    appBytes.fill(0);
    adminBytes.fill(0);
  }
}

function wipeVaultPair(pair) {
  if (!pair) return;
  if (pair.appBytes) pair.appBytes.fill(0);
  if (pair.adminBytes) pair.adminBytes.fill(0);
}

async function assertVaultFilesUnchanged(expectedPair) {
  const app = await readExactBinaryFile(APP_VAULT_PATH, MAX_ENVELOPE_BYTES);
  const admin = await readExactBinaryFile(ADMIN_VAULT_PATH, MAX_ENVELOPE_BYTES);
  try {
    if (!app.equals(expectedPair.appBytes) || !admin.equals(expectedPair.adminBytes)) {
      throw new Error('An encrypted vault changed during cutover; deletion remains blocked.');
    }
  } finally {
    app.fill(0);
    admin.fill(0);
  }
}

async function transitionMarker(context, kind, nextState) {
  const nextMarker = Object.freeze({ ...context.marker, [kind]: nextState });
  const nextBytes = await replaceMigrationMarker(nextMarker, context.bytes);
  context.bytes.fill(0);
  context.marker = nextMarker;
  context.bytes = nextBytes;
}

async function deleteOneSource({
  kind,
  originalPath,
  pendingPath,
  expectedValues,
  markerContext,
  authenticated,
  masterKey,
}) {
  let state = await sourceState(
    originalPath,
    pendingPath,
    kind,
    markerContext.marker[kind]
  );

  if (markerContext.marker[kind] === 'deleted') return;
  const expectedSourceHmac = markerContext.marker[`${kind}SourceHmac`];

  if (state.original) {
    const originalBytes = await comparePlaintext(
      originalPath,
      kind,
      expectedValues,
      expectedSourceHmac,
      masterKey
    );
    try {
      await assertVaultFilesUnchanged(authenticated);
      await stageLegacyForDeletion(originalPath, originalBytes);
    } finally {
      originalBytes.fill(0);
    }
    state = await sourceState(
      originalPath,
      pendingPath,
      kind,
      markerContext.marker[kind]
    );
  }

  let pendingBytes;
  try {
    if (state.pending) {
      pendingBytes = await comparePlaintext(
        pendingPath,
        kind,
        expectedValues,
        expectedSourceHmac,
        masterKey
      );
    }
    await assertVaultFilesUnchanged(authenticated);

    if (markerContext.marker[kind] === 'original') {
      // On a resumed run the pending name may have been observed after an
      // earlier flush failure. Re-establish the metadata barrier before the
      // marker can authorize deletion.
      await syncProjectDirectory();
      // This durable state is written before unlink. If power is lost after the
      // unlink, a missing pending file is accepted only because this transition
      // proves deletion of that exact, twice-compared generation was authorized.
      await transitionMarker(markerContext, kind, 'delete-authorized');
    }

    if (state.pending) {
      await assertVaultFilesUnchanged(authenticated);
      await unlinkExactPendingFile(pendingPath, pendingBytes);
    }
  } finally {
    if (pendingBytes) pendingBytes.fill(0);
  }

  state = await sourceState(
    originalPath,
    pendingPath,
    kind,
    markerContext.marker[kind]
  );
  if (state.original || state.pending) {
    throw new Error(`The ${kind} plaintext remains after its authorized deletion.`);
  }
  if (markerContext.marker[kind] !== 'deleted') {
    // A retry can observe a missing pending path after an earlier unlink whose
    // directory flush failed. Do not advance the marker until a fresh barrier
    // succeeds.
    await syncProjectDirectory();
    await transitionMarker(markerContext, kind, 'deleted');
  }
}

async function runLocked(argv, prompt) {
  if (argv.length !== 0) {
    throw new Error(
      'This command accepts no arguments. Passwords must never be passed on the command line.'
    );
  }
  if (!(await pathExists(MIGRATION_MARKER_PATH))) {
    throw new Error('No verified vault migration is pending.');
  }

  const markerContext = await readMigrationMarker();
  if (markerContext.marker.state === 'sealing') {
    markerContext.bytes.fill(0);
    throw new Error('Vault sealing was interrupted; rerun npm run vault:seal first.');
  }

  let password;
  let authenticated;
  let finalPair;
  let masterKey;
  try {
    console.log('\nFinal password-vault cutover');
    console.log('  Each plaintext source is compared, hard-linked to a fixed');
    console.log('  pending-delete path and flushed before the original name is');
    console.log('  removed. It is compared again, durably authorized and deleted.');
    console.log('  An interrupted cutover can be resumed safely.\n');

    password = await prompt({
      prompt: '  Vault password: ',
      minBytes: 1,
      maxBytes: MAX_PASSWORD_BYTES,
    });
    authenticated = await readVaultPair(password);
    if (
      !matchesSha256Commitment(
        authenticated.appBytes,
        markerContext.marker.appVaultSha256
      ) ||
      !matchesSha256Commitment(
        authenticated.adminBytes,
        markerContext.marker.adminVaultSha256
      )
    ) {
      throw new Error(
        'An authenticated vault generation does not match the migration marker.'
      );
    }
    masterKey = require('../src/crypto').parseMasterKey(
      authenticated.app.ENCRYPTION_KEY
    );
    if (
      !matchesSha256Commitment(
        masterKey,
        markerContext.marker.masterKeySha256
      )
    ) {
      throw new Error(
        'The authenticated app vault master key does not match the migration marker.'
      );
    }

    await deleteOneSource({
      kind: 'admin',
      originalPath: LEGACY_ADMIN_PATH,
      pendingPath: PENDING_DELETE_ADMIN_PATH,
      expectedValues: authenticated.admin,
      markerContext,
      authenticated,
      masterKey,
    });
    await deleteOneSource({
      kind: 'app',
      originalPath: LEGACY_APP_PATH,
      pendingPath: PENDING_DELETE_APP_PATH,
      expectedValues: authenticated.app,
      markerContext,
      authenticated,
      masterKey,
    });

    for (const pathname of [
      LEGACY_APP_PATH,
      LEGACY_ADMIN_PATH,
      PENDING_DELETE_APP_PATH,
      PENDING_DELETE_ADMIN_PATH,
    ]) {
      if (await pathExists(pathname)) {
        throw new Error('Plaintext deletion is incomplete; the migration marker remains blocking.');
      }
    }
    if (markerContext.marker.app !== 'deleted' || markerContext.marker.admin !== 'deleted') {
      throw new Error('The durable marker does not record both plaintext deletions.');
    }

    finalPair = await readVaultPair(password);
    if (
      !finalPair.appBytes.equals(authenticated.appBytes) ||
      !finalPair.adminBytes.equals(authenticated.adminBytes) ||
      !equalValues(finalPair.app, authenticated.app) ||
      !equalValues(finalPair.admin, authenticated.admin)
    ) {
      throw new Error('A vault changed before finalization; the migration marker remains blocking.');
    }

    await unlinkExactMigrationArtifact(MIGRATION_MARKER_PATH, markerContext.bytes);

    console.log('\n  COMPLETE  Plaintext .env and .env.admin were deleted.');
    console.log('  VERIFIED  Both encrypted vaults still authenticate after deletion.');
    console.log('  NOTE      Normal deletion cannot guarantee forensic erasure on an SSD.\n');
  } finally {
    if (markerContext.bytes) markerContext.bytes.fill(0);
    if (password) password.fill(0);
    if (masterKey) masterKey.fill(0);
    wipeVaultPair(authenticated);
    wipeVaultPair(finalPair);
  }
}

async function main(runtime = {}) {
  const argv = runtime.argv || process.argv.slice(2);
  const prompt = runtime.promptSecret || promptSecret;
  return withMigrationOperationLock(() => runLocked(argv, prompt));
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`\n  VAULT CUTOVER FAILED  ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = Object.freeze({ main });
