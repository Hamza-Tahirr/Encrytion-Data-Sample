#!/usr/bin/env node

'use strict';

const {
  MAX_PASSWORD_BYTES,
  MAX_ENVELOPE_BYTES,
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
  readExactRegularFile,
  readExactBinaryFile,
  readMigrationMarker,
  matchesSha256Commitment,
  matchesSourceHmac,
} = require('./lib/vault-files');

async function physicalSourceState(marker, kind, originalPath, pendingPath) {
  const original = await pathExists(originalPath);
  const pending = await pathExists(pendingPath);
  const durable = marker[kind];
  if (original && pending && durable !== 'original') {
    throw new Error(`Both active and pending-delete ${kind} plaintext files exist.`);
  }
  if (durable === 'original' && !original && !pending) {
    throw new Error(`${kind} plaintext disappeared before deletion was authorized.`);
  }
  if (durable === 'delete-authorized' && original) {
    throw new Error(`${kind} plaintext reappeared after deletion was authorized.`);
  }
  if (durable === 'deleted' && (original || pending)) {
    throw new Error(`${kind} plaintext reappeared after its recorded deletion.`);
  }
  return { original, pending, durable };
}

async function migrationStatus() {
  const markerExists = await pathExists(MIGRATION_MARKER_PATH);
  if (!markerExists) {
    const unexpected = await Promise.all([
      pathExists(LEGACY_APP_PATH),
      pathExists(LEGACY_ADMIN_PATH),
      pathExists(PENDING_DELETE_APP_PATH),
      pathExists(PENDING_DELETE_ADMIN_PATH),
    ]);
    if (unexpected.some(Boolean)) {
      throw new Error(
        'Plaintext configuration exists without a migration marker; normal launch is blocked.'
      );
    }
    return { name: 'complete', marker: null, markerBytes: null };
  }

  const markerInfo = await readMigrationMarker();
  try {
    if (markerInfo.marker.state === 'sealing') {
      return {
        name: 'seal-resume-required',
        marker: markerInfo.marker,
        markerBytes: markerInfo.bytes,
      };
    }

    const app = await physicalSourceState(
      markerInfo.marker,
      'app',
      LEGACY_APP_PATH,
      PENDING_DELETE_APP_PATH
    );
    const admin = await physicalSourceState(
      markerInfo.marker,
      'admin',
      LEGACY_ADMIN_PATH,
      PENDING_DELETE_ADMIN_PATH
    );
    const pristine =
      app.durable === 'original' &&
      admin.durable === 'original' &&
      app.original &&
      admin.original &&
      !app.pending &&
      !admin.pending;
    return {
      name: pristine ? 'validation-pending' : 'cutover-resume-required',
      marker: markerInfo.marker,
      markerBytes: markerInfo.bytes,
    };
  } catch (error) {
    markerInfo.bytes.fill(0);
    throw error;
  }
}

async function verifyExistingSourceCommitments(marker, masterKey) {
  const checks = [
    ['app', LEGACY_APP_PATH],
    ['app', PENDING_DELETE_APP_PATH],
    ['admin', LEGACY_ADMIN_PATH],
    ['admin', PENDING_DELETE_ADMIN_PATH],
  ];
  for (const [kind, pathname] of checks) {
    if (!(await pathExists(pathname))) continue;
    const bytes = await readExactRegularFile(pathname);
    try {
      if (
        !matchesSourceHmac(
          masterKey,
          kind,
          bytes,
          marker[`${kind}SourceHmac`]
        )
      ) {
        throw new Error(
          `The ${kind} plaintext no longer matches the migration commitment.`
        );
      }
    } finally {
      bytes.fill(0);
    }
  }
}

async function main(runtime = {}) {
  const argv = runtime.argv || process.argv.slice(2);
  const prompt = runtime.promptSecret || promptSecret;
  if (argv.length !== 0) {
    throw new Error(
      'This command accepts no arguments. Passwords must never be passed on the command line.'
    );
  }

  const status = await migrationStatus();
  let password;
  let appBytes;
  let adminBytes;
  let masterKey;
  try {
    if (status.name === 'seal-resume-required') {
      throw new Error('Vault sealing was interrupted; rerun npm run vault:seal.');
    }

    password = await prompt({
      prompt: '  Vault password: ',
      minBytes: 1,
      maxBytes: MAX_PASSWORD_BYTES,
    });
    appBytes = await readExactBinaryFile(APP_VAULT_PATH, MAX_ENVELOPE_BYTES);
    adminBytes = await readExactBinaryFile(ADMIN_VAULT_PATH, MAX_ENVELOPE_BYTES);
    const app = openPayload(appBytes, 'app', password);
    openPayload(adminBytes, 'admin', password);
    if (status.marker) {
      if (
        !matchesSha256Commitment(appBytes, status.marker.appVaultSha256) ||
        !matchesSha256Commitment(adminBytes, status.marker.adminVaultSha256)
      ) {
        throw new Error(
          'An authenticated vault generation does not match the migration marker.'
        );
      }
    }
    masterKey = require('../src/crypto').parseMasterKey(app.ENCRYPTION_KEY);
    if (status.marker) {
      if (!matchesSha256Commitment(masterKey, status.marker.masterKeySha256)) {
        throw new Error(
          'The authenticated app vault master key does not match the migration marker.'
        );
      }
      await verifyExistingSourceCommitments(status.marker, masterKey);
    }

    console.log('\n  VERIFIED  App and admin vaults authenticated; no values were printed.');
    if (status.name === 'complete') {
      console.log('  STATUS    Vault cutover is complete.\n');
    } else if (status.name === 'validation-pending') {
      console.log('  STATUS    Read-only validation and plaintext deletion are still pending.\n');
    } else {
      console.log('  STATUS    Cutover was interrupted; rerun npm run vault:cutover to resume.\n');
    }
  } finally {
    if (status.markerBytes) status.markerBytes.fill(0);
    if (password) password.fill(0);
    if (appBytes) appBytes.fill(0);
    if (adminBytes) adminBytes.fill(0);
    if (masterKey) masterKey.fill(0);
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`\n  VAULT CHECK FAILED  ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = Object.freeze({ main, migrationStatus });
