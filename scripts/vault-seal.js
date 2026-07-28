#!/usr/bin/env node

'use strict';

const crypto = require('node:crypto');
const {
  MIN_PASSWORD_BYTES,
  MAX_PASSWORD_BYTES,
  MAX_ENVELOPE_BYTES,
  validatePayload,
  sealPayload,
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
  parseLegacyEnv,
  sha256Hex,
  sourceHmacHex,
  newMigrationMarker,
  readMigrationMarker,
  createMigrationMarker,
  replaceMigrationMarker,
  createPrivateFileAtomically,
  withMigrationOperationLock,
  unlinkExactMigrationArtifact,
  equalValues,
} = require('./lib/vault-files');

const HELP = `
Seal or resume the one-time password-vault migration

  npm run vault:seal
      Validate the two plaintext staging files, prompt locally for a hidden
      password, and create or safely resume the app/admin vault pair.

  npm run vault:seal -- --abort
      Before cutover only, remove partial encrypted vault/marker artifacts after
      proving a valid pre-cutover marker and both plaintext sources still exist.
      Existing vaults are password-authenticated and any existing app vault must
      contain the same master key. This never removes .env or .env.admin.

  npm run vault:seal -- --help
      Print this text without reading configuration.

Passwords are never accepted through arguments or environment variables.
`;

function parseArgs(argv) {
  if (argv.length === 0) return { help: false, abort: false };
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) {
    return { help: true, abort: false };
  }
  if (argv.length === 1 && argv[0] === '--abort') {
    return { help: false, abort: true };
  }
  throw new Error('Valid options are --help and --abort. Passwords must never be arguments.');
}

function validateEffectiveApp(values) {
  for (const key of ['DB_USER', 'DB_PASSWORD', 'DB_NAME', 'ENCRYPTION_KEY']) {
    if (typeof values[key] !== 'string' || values[key].trim() === '') {
      throw new Error(`Legacy app configuration is missing required setting ${key}.`);
    }
  }
  if (values.DB_USER.trim() !== 'cv_app') {
    throw new Error('DB_USER must be the restricted cv_app account before vault migration.');
  }
  if (String(values.ENCRYPTION_ENABLED || 'true').trim().toLowerCase() === 'false') {
    throw new Error('Encryption must be enabled before vault migration.');
  }

  const keyRing = require('../src/crypto').createKeyRing(values.ENCRYPTION_KEY.trim());
  for (const value of Object.values(keyRing)) {
    if (Buffer.isBuffer(value)) value.fill(0);
  }
}

function validateEffectiveAdmin(values) {
  for (const key of ['DB_ADMIN_USER', 'DB_ADMIN_PASSWORD']) {
    if (typeof values[key] !== 'string' || values[key].trim() === '') {
      throw new Error(`Legacy admin configuration is missing required setting ${key}.`);
    }
  }
}

async function readValidatedSources() {
  let appBytes;
  let adminBytes;
  let masterKey;
  try {
    appBytes = await readExactRegularFile(LEGACY_APP_PATH);
    adminBytes = await readExactRegularFile(LEGACY_ADMIN_PATH);
    const app = parseLegacyEnv(appBytes, 'app', validatePayload);
    const admin = parseLegacyEnv(adminBytes, 'admin', validatePayload);
    validateEffectiveApp(app);
    validateEffectiveAdmin(admin);
    masterKey = require('../src/crypto').parseMasterKey(app.ENCRYPTION_KEY);
    return {
      app,
      admin,
      commitments: Object.freeze({
        appSourceHmac: sourceHmacHex(masterKey, 'app', appBytes),
        adminSourceHmac: sourceHmacHex(masterKey, 'admin', adminBytes),
        masterKeySha256: sha256Hex(masterKey),
      }),
    };
  } finally {
    if (appBytes) appBytes.fill(0);
    if (adminBytes) adminBytes.fill(0);
    if (masterKey) masterKey.fill(0);
  }
}

function sameMasterKey(left, right) {
  const cryptoModule = require('../src/crypto');
  let leftKey;
  let rightKey;
  try {
    leftKey = cryptoModule.parseMasterKey(left);
    rightKey = cryptoModule.parseMasterKey(right);
    return crypto.timingSafeEqual(leftKey, rightKey);
  } finally {
    if (leftKey) leftKey.fill(0);
    if (rightKey) rightKey.fill(0);
  }
}

async function abortPartialMigration(prompt) {
  if (!(await pathExists(MIGRATION_MARKER_PATH))) {
    throw new Error(
      'No pre-cutover migration marker exists; refusing to remove any vault.'
    );
  }
  if (
    (await pathExists(PENDING_DELETE_APP_PATH)) ||
    (await pathExists(PENDING_DELETE_ADMIN_PATH))
  ) {
    throw new Error(
      'Plaintext deletion has started; abort is no longer allowed. Resume vault:cutover.'
    );
  }

  let markerInfo;
  let appBytes;
  let adminBytes;
  let password;
  try {
    markerInfo = await readMigrationMarker();
    if (
      markerInfo.marker.app !== 'original' ||
      markerInfo.marker.admin !== 'original'
    ) {
      throw new Error(
        'Plaintext deletion was already authorized; abort is no longer allowed.'
      );
    }

    // Prove both recovery sources are complete before deleting any encrypted copy.
    const sources = await readValidatedSources();
    if (
      sources.commitments.masterKeySha256 !==
      markerInfo.marker.masterKeySha256
    ) {
      throw new Error(
        'The staging ENCRYPTION_KEY differs from the migration marker; restore the original key before aborting.'
      );
    }
    const appExists = await pathExists(APP_VAULT_PATH);
    const adminExists = await pathExists(ADMIN_VAULT_PATH);
    if (appExists || adminExists) {
      password = await prompt({
        prompt: '  Existing vault password (input hidden): ',
        minBytes: 1,
        maxBytes: MAX_PASSWORD_BYTES,
      });
    }
    if (appExists) {
      appBytes = await readExactBinaryFile(APP_VAULT_PATH, MAX_ENVELOPE_BYTES);
      const existingApp = openPayload(appBytes, 'app', password);
      if (!sameMasterKey(existingApp.ENCRYPTION_KEY, sources.app.ENCRYPTION_KEY)) {
        throw new Error(
          'The staging ENCRYPTION_KEY differs from the authenticated app vault; abort refused.'
        );
      }
    }
    if (adminExists) {
      adminBytes = await readExactBinaryFile(ADMIN_VAULT_PATH, MAX_ENVELOPE_BYTES);
      openPayload(adminBytes, 'admin', password);
    }

    let removed = 0;
    if (adminBytes) {
      await unlinkExactMigrationArtifact(ADMIN_VAULT_PATH, adminBytes);
      removed += 1;
    }
    if (appBytes) {
      await unlinkExactMigrationArtifact(APP_VAULT_PATH, appBytes);
      removed += 1;
    }
    await unlinkExactMigrationArtifact(
      MIGRATION_MARKER_PATH,
      markerInfo.bytes
    );
    removed += 1;

    console.log(
      `\n  ABORTED   ${removed} encrypted migration artifact(s) were removed.\n` +
        '  SAFE      Both plaintext staging files remain validated and untouched.\n'
    );
  } finally {
    if (markerInfo && markerInfo.bytes) markerInfo.bytes.fill(0);
    if (appBytes) appBytes.fill(0);
    if (adminBytes) adminBytes.fill(0);
    if (password) password.fill(0);
  }
}

async function openAndCompare(pathname, kind, password, expectedValues) {
  const bytes = await readExactBinaryFile(pathname, MAX_ENVELOPE_BYTES);
  try {
    const values = openPayload(bytes, kind, password);
    if (!equalValues(values, expectedValues)) {
      throw new Error(
        `The existing ${kind} vault does not match the current plaintext staging file.`
      );
    }
    return sha256Hex(bytes);
  } finally {
    bytes.fill(0);
  }
}

async function runLocked(options, prompt) {
  if (options.abort) {
    await abortPartialMigration(prompt);
    return;
  }
  if (
    (await pathExists(PENDING_DELETE_APP_PATH)) ||
    (await pathExists(PENDING_DELETE_ADMIN_PATH))
  ) {
    throw new Error('Plaintext deletion has started; rerun vault:cutover instead.');
  }

  const sources = await readValidatedSources();
  const markerExists = await pathExists(MIGRATION_MARKER_PATH);
  const appExists = await pathExists(APP_VAULT_PATH);
  const adminExists = await pathExists(ADMIN_VAULT_PATH);

  if (!markerExists && (appExists || adminExists)) {
    throw new Error(
      'Encrypted vault artifacts exist without a pre-cutover marker; refusing to alter them.'
    );
  }

  let marker;
  let markerBytes;
  let password;
  let appEnvelope;
  let adminEnvelope;
  let appVaultSha256;
  let adminVaultSha256;
  let migrationStarted = markerExists;
  try {
    if (markerExists) {
      ({ marker, bytes: markerBytes } = await readMigrationMarker());
      if (marker.app !== 'original' || marker.admin !== 'original') {
        throw new Error('Plaintext deletion has already been authorized; resume vault:cutover.');
      }
      if (marker.state === 'validation-pending' && (!appExists || !adminExists)) {
        throw new Error(
          'A verified vault pair is incomplete. Run vault:seal -- --abort before resealing.'
        );
      }
      if (sources.commitments.masterKeySha256 !== marker.masterKeySha256) {
        throw new Error(
          'The staging ENCRYPTION_KEY changed after migration began; restore the original key.'
        );
      }
      if (
        sources.commitments.appSourceHmac !== marker.appSourceHmac ||
        sources.commitments.adminSourceHmac !== marker.adminSourceHmac
      ) {
        throw new Error(
          'A staging source changed after migration began. Use vault:seal -- --abort before resealing corrected non-key settings.'
        );
      }
    } else {
      marker = newMigrationMarker(sources.commitments);
    }

    const existingCount = Number(appExists) + Number(adminExists);
    console.log('\nSeal local configuration into password-encrypted vaults');
    if (existingCount === 0) {
      console.log('  Input is hidden. Use a strong password of at least 16 UTF-8 bytes.');
      console.log('  Losing this password can make all existing encrypted data unrecoverable.\n');
      password = await prompt({
        prompt: '  New vault password: ',
        confirm: true,
        confirmPrompt: '  Confirm vault password: ',
        minBytes: MIN_PASSWORD_BYTES,
        maxBytes: MAX_PASSWORD_BYTES,
      });
    } else {
      console.log(`  Resuming an interrupted seal (${existingCount}/2 vault files present).`);
      console.log('  Enter the same password chosen for the existing vault file.\n');
      password = await prompt({
        prompt: '  Existing vault password: ',
        minBytes: 1,
        maxBytes: MAX_PASSWORD_BYTES,
      });
    }

    if (appExists) {
      await openAndCompare(APP_VAULT_PATH, 'app', password, sources.app);
    } else {
      appEnvelope = sealPayload('app', sources.app, password);
    }
    if (adminExists) {
      await openAndCompare(ADMIN_VAULT_PATH, 'admin', password, sources.admin);
    } else {
      adminEnvelope = sealPayload('admin', sources.admin, password);
    }

    if (!markerExists) {
      markerBytes = await createMigrationMarker(marker);
      migrationStarted = true;
    }
    if (!appExists) {
      await createPrivateFileAtomically(APP_VAULT_PATH, appEnvelope);
    }
    if (!adminExists) {
      await createPrivateFileAtomically(ADMIN_VAULT_PATH, adminEnvelope);
    }

    appVaultSha256 = await openAndCompare(
      APP_VAULT_PATH,
      'app',
      password,
      sources.app
    );
    adminVaultSha256 = await openAndCompare(
      ADMIN_VAULT_PATH,
      'admin',
      password,
      sources.admin
    );

    if (marker.state === 'sealing') {
      const nextMarker = Object.freeze({
        ...marker,
        state: 'validation-pending',
        appVaultSha256,
        adminVaultSha256,
      });
      const nextBytes = await replaceMigrationMarker(nextMarker, markerBytes);
      markerBytes.fill(0);
      markerBytes = nextBytes;
      marker = nextMarker;
    } else if (
      marker.appVaultSha256 !== appVaultSha256 ||
      marker.adminVaultSha256 !== adminVaultSha256
    ) {
      throw new Error(
        'A verified vault generation changed after sealing; abort and reseal before cutover.'
      );
    }

    console.log('\n  VERIFIED  Both encrypted vaults were sealed and reopened successfully.');
    console.log('  SAFE      The two plaintext env files are still present for validation.');
    console.log('  NEXT      Run the documented read-only checks, then npm run vault:cutover.\n');
  } catch (error) {
    if (migrationStarted) {
      error.message +=
        ' Migration artifacts were left intact for safe resume. ' +
        'Rerun vault:seal, or use vault:seal -- --abort before cutover.';
    }
    throw error;
  } finally {
    if (markerBytes) markerBytes.fill(0);
    if (password) password.fill(0);
    if (appEnvelope) appEnvelope.fill(0);
    if (adminEnvelope) adminEnvelope.fill(0);
  }
}

async function main(runtime = {}) {
  const argv = runtime.argv || process.argv.slice(2);
  const prompt = runtime.promptSecret || promptSecret;
  const options = parseArgs(argv);
  if (options.help) {
    console.log(HELP);
    return;
  }
  return withMigrationOperationLock(() => runLocked(options, prompt));
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`\n  VAULT SEAL FAILED  ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = Object.freeze({ main, parseArgs });
