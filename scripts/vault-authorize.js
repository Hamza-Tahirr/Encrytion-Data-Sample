#!/usr/bin/env node

'use strict';

const fsp = require('node:fs/promises');
const {
  MAX_PASSWORD_BYTES,
  openPayload,
  sealPayload,
  validatePayload,
} = require('./lib/vault-envelope');
const { promptSecret } = require('./lib/secret-prompt');
const {
  APP_VAULT_PATH,
  LEGACY_APP_PATH,
  LEGACY_ADMIN_PATH,
  PENDING_DELETE_APP_PATH,
  PENDING_DELETE_ADMIN_PATH,
  MIGRATION_MARKER_PATH,
  pathExists,
  readExactBinaryFile,
  replacePrivateFileAtomically,
  equalValues,
} = require('./lib/vault-files');

const EMAIL_PATTERN =
  /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;

function wipeKeyRing(keyRing) {
  if (!keyRing || typeof keyRing !== 'object') return;
  for (const value of Object.values(keyRing)) {
    if (Buffer.isBuffer(value)) value.fill(0);
  }
}

async function assertCutoverComplete() {
  if (
    (await pathExists(MIGRATION_MARKER_PATH)) ||
    (await pathExists(LEGACY_APP_PATH)) ||
    (await pathExists(LEGACY_ADMIN_PATH)) ||
    (await pathExists(PENDING_DELETE_APP_PATH)) ||
    (await pathExists(PENDING_DELETE_ADMIN_PATH))
  ) {
    throw new Error('Finish the verified vault cutover before updating authorisations.');
  }
}

async function main() {
  if (process.argv.length !== 2) {
    throw new Error('This command accepts no arguments; email and password are entered locally.');
  }
  await assertCutoverComplete();

  let password;
  let emailBytes;
  let existingEnvelope;
  let replacementEnvelope;
  let keyRing;

  try {
    console.log('\nAdd an authorised login without storing the email address');
    console.log('  Both inputs are hidden and neither value is printed.\n');
    password = await promptSecret({
      prompt: '  Vault password: ',
      minBytes: 1,
      maxBytes: MAX_PASSWORD_BYTES,
    });
    emailBytes = await promptSecret({
      prompt: '  Email address to authorise: ',
      minBytes: 3,
      maxBytes: 320,
    });

    const email = emailBytes.toString('utf8').trim().toLowerCase();
    if (!EMAIL_PATTERN.test(email)) {
      throw new Error('The entered address is not a valid email address.');
    }

    existingEnvelope = await readExactBinaryFile(APP_VAULT_PATH, 256 * 1024);
    const currentValues = openPayload(existingEnvelope, 'app', password);
    keyRing = require('../src/crypto').createKeyRing(currentValues.ENCRYPTION_KEY.trim());
    const cryptoModule = require('../src/crypto');
    const hash = cryptoModule.allowlistHash(keyRing, email);

    const existingHashes = String(currentValues.AUTHORIZED_USERS || '')
      .split(',')
      .map((entry) => entry.trim().toLowerCase())
      .filter((entry) => /^[0-9a-f]{64}$/.test(entry));

    if (existingHashes.includes(hash)) {
      console.log('\n  UNCHANGED  This address is already authorised.\n');
      return;
    }

    const nextValues = Object.assign(Object.create(null), currentValues, {
      AUTHORIZED_USERS: [...existingHashes, hash].join(','),
    });
    const validated = validatePayload('app', nextValues);
    replacementEnvelope = sealPayload('app', validated, password);
    const reopened = openPayload(replacementEnvelope, 'app', password);
    if (!equalValues(validated, reopened)) {
      throw new Error('The updated vault failed its authenticated self-check.');
    }

    await replacePrivateFileAtomically(
      APP_VAULT_PATH,
      replacementEnvelope,
      existingEnvelope
    );
    console.log(
      `\n  UPDATED   App vault now contains ${existingHashes.length + 1} opaque ` +
        `authorisation entr${existingHashes.length === 0 ? 'y' : 'ies'}.\n` +
        '  RESTART   Restart the app to load the new vault generation.\n'
    );
  } finally {
    if (password) password.fill(0);
    if (emailBytes) emailBytes.fill(0);
    if (existingEnvelope) existingEnvelope.fill(0);
    if (replacementEnvelope) replacementEnvelope.fill(0);
    wipeKeyRing(keyRing);
  }
}

main().catch((error) => {
  console.error(`\n  VAULT AUTHORISE FAILED  ${error.message}\n`);
  process.exitCode = 1;
});
