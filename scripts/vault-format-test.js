#!/usr/bin/env node

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');

const vault = require('./lib/vault-envelope');
const {
  promptSecret,
  SecretPromptCancelledError,
  SecretPromptMismatchError,
} = require('./lib/secret-prompt');

let assertions = 0;

function check(value, message) {
  assertions += 1;
  assert.ok(value, message);
}

function equal(actual, expected, message) {
  assertions += 1;
  assert.equal(actual, expected, message);
}

function throws(fn, error, message) {
  assertions += 1;
  assert.throws(fn, error, message);
}

async function rejects(fn, error, message) {
  assertions += 1;
  await assert.rejects(fn, error, message);
}

function makeFastCodec(counter = { calls: 0 }) {
  let randomCounter = 0;
  return vault._testing.createCodec({
    deriveKey(password, salt) {
      counter.calls += 1;
      return crypto
        .createHash('sha256')
        .update('vault-format-test\0')
        .update(password)
        .update(salt)
        .digest();
    },
    randomBytes(length) {
      randomCounter += 1;
      return Buffer.alloc(length, randomCounter);
    },
  });
}

function sampleApp() {
  const values = Object.create(null);
  values.PORT = '3000';
  values.NODE_ENV = 'development';
  values.DB_USER = 'cv_app';
  values.DB_PASSWORD = 'not-a-real-db-password';
  values.ENCRYPTION_KEY = 'a'.repeat(64);
  values.APP_NAME = 'CV Collector — محفوظ';
  values.SMTP_PASSWORD = '';
  values.AUTHORIZED_USERS = '';
  return values;
}

function sampleAdmin() {
  return {
    DB_ADMIN_USER: 'maintenance-user',
    DB_ADMIN_PASSWORD: 'not-a-real-admin-password',
  };
}

function testRoundTripsAndSchema() {
  const codec = makeFastCodec();
  const password = Buffer.from('correct horse battery staple');
  const appEnvelope = codec.sealPayload('app', sampleApp(), password);
  const app = codec.openPayload(appEnvelope, 'app', password);

  check(Buffer.isBuffer(appEnvelope), 'seal returns a Buffer');
  check(appEnvelope.subarray(0, 8).equals(vault.MAGIC), 'magic is present');
  equal(appEnvelope.readUInt8(8), 1, 'version is v1');
  equal(appEnvelope.readUInt8(9), 1, 'app kind is encoded');
  equal(appEnvelope.readUInt8(14), 17, 'scrypt log2(N) is fixed');
  equal(appEnvelope.readUInt32BE(16), 8, 'scrypt r is fixed');
  equal(appEnvelope.readUInt32BE(20), 1, 'scrypt p is fixed');
  equal(appEnvelope.readUInt8(24), 32, 'salt length is fixed');
  equal(appEnvelope.readUInt8(25), 12, 'nonce length is fixed');
  equal(appEnvelope.readUInt8(26), 16, 'tag length is fixed');
  equal(Object.getPrototypeOf(app), null, 'opened values have no prototype');
  check(Object.isFrozen(app), 'opened values are frozen');
  equal(app.APP_NAME, sampleApp().APP_NAME, 'Unicode survives a round trip');
  equal(app.SMTP_PASSWORD, '', 'empty strings survive a round trip');
  equal(Object.keys(app)[0], 'PORT', 'payload is returned in canonical order');

  const adminEnvelope = codec.sealPayload('admin', sampleAdmin(), password);
  equal(adminEnvelope.readUInt8(9), 2, 'admin kind is encoded');
  const admin = codec.openPayload(adminEnvelope, 'admin', password);
  equal(admin.DB_ADMIN_USER, sampleAdmin().DB_ADMIN_USER, 'admin round trip works');

  throws(
    () => codec.openPayload(appEnvelope, 'admin', password),
    vault.VaultKindError,
    'app vault cannot be opened as admin'
  );
  throws(
    () => codec.openPayload(adminEnvelope, 'app', password),
    vault.VaultKindError,
    'admin vault cannot be opened as app'
  );

  const unknown = sampleApp();
  unknown.DB_ADMIN_PASSWORD = 'must-not-cross-boundary';
  throws(
    () => codec.sealPayload('app', unknown, password),
    vault.VaultPayloadError,
    'admin setting is rejected from app payload'
  );
  throws(
    () => codec.sealPayload('admin', { ...sampleAdmin(), DB_USER: 'cv_app' }, password),
    vault.VaultPayloadError,
    'app setting is rejected from admin payload'
  );
  throws(
    () => codec.sealPayload('app', { PORT: 3000 }, password),
    vault.VaultPayloadError,
    'non-string setting is rejected'
  );
  throws(
    () => codec.sealPayload('app', { PORT: '3000\0oops' }, password),
    vault.VaultPayloadError,
    'NUL in setting is rejected'
  );
  throws(
    () => codec.sealPayload('app', { constructor: 'pollution' }, password),
    vault.VaultPayloadError,
    'prototype-related unknown setting is rejected'
  );

  const getter = {};
  Object.defineProperty(getter, 'PORT', {
    enumerable: true,
    get() {
      throw new Error('getter must never run');
    },
  });
  throws(
    () => codec.sealPayload('app', getter, password),
    vault.VaultPayloadError,
    'accessor setting is rejected without invocation'
  );

  const shortPassword = Buffer.from('too short');
  throws(
    () => codec.sealPayload('app', sampleApp(), shortPassword),
    vault.VaultPasswordError,
    'new vaults enforce a 16-byte minimum'
  );
  password.fill(0);
  shortPassword.fill(0);
}

function testAuthenticationAndPreKdfValidation() {
  const counter = { calls: 0 };
  const codec = makeFastCodec(counter);
  const password = Buffer.from('correct horse battery staple');
  const envelope = codec.sealPayload('app', sampleApp(), password);
  equal(counter.calls, 1, 'seal derives one key');

  const tamperedCiphertext = Buffer.from(envelope);
  tamperedCiphertext[vault.HEADER_BYTES + vault.SALT_BYTES + vault.NONCE_BYTES] ^= 1;
  throws(
    () => codec.openPayload(tamperedCiphertext, 'app', password),
    (error) =>
      error instanceof vault.VaultAuthenticationError &&
      error.message === 'Vault authentication failed.',
    'ciphertext tampering has a generic authentication error'
  );

  const tamperedTag = Buffer.from(envelope);
  tamperedTag[tamperedTag.length - 1] ^= 1;
  throws(
    () => codec.openPayload(tamperedTag, 'app', password),
    (error) =>
      error instanceof vault.VaultAuthenticationError &&
      error.message === 'Vault authentication failed.',
    'tag tampering has the same generic authentication error'
  );

  const wrong = Buffer.from('this is definitely the wrong password');
  throws(
    () => codec.openPayload(envelope, 'app', wrong),
    (error) =>
      error instanceof vault.VaultAuthenticationError &&
      error.message === 'Vault authentication failed.',
    'wrong password has the same generic authentication error'
  );

  const structuralMutations = [
    ['magic', 0, 0xff],
    ['version', 8, 2],
    ['kind id', 9, 9],
    ['KDF id', 10, 9],
    ['cipher id', 11, 9],
    ['flags', 13, 1],
    ['log N', 14, 16],
    ['reserved byte', 15, 1],
    ['r', 19, 9],
    ['p', 23, 2],
    ['salt length', 24, 31],
    ['nonce length', 25, 11],
    ['tag length', 26, 15],
    ['reserved byte 2', 27, 1],
  ];

  for (const [label, offset, value] of structuralMutations) {
    const malformed = Buffer.from(envelope);
    malformed[offset] = value;
    const before = counter.calls;
    throws(
      () => codec.openPayload(malformed, 'app', password),
      vault.VaultFormatError,
      `${label} is rejected`
    );
    equal(counter.calls, before, `${label} is rejected before KDF`);
  }

  const badLength = Buffer.from(envelope);
  badLength.writeUInt32BE(badLength.readUInt32BE(28) + 1, 28);
  const beforeLength = counter.calls;
  throws(
    () => codec.openPayload(badLength, 'app', password),
    vault.VaultFormatError,
    'inconsistent ciphertext length is rejected'
  );
  equal(counter.calls, beforeLength, 'inconsistent length is rejected before KDF');

  const trailing = Buffer.concat([envelope, Buffer.from([0])]);
  const beforeTrailing = counter.calls;
  throws(
    () => codec.openPayload(trailing, 'app', password),
    vault.VaultFormatError,
    'trailing bytes are rejected'
  );
  equal(counter.calls, beforeTrailing, 'trailing bytes are rejected before KDF');

  const truncated = envelope.subarray(0, envelope.length - 1);
  const beforeTruncated = counter.calls;
  throws(
    () => codec.openPayload(truncated, 'app', password),
    vault.VaultFormatError,
    'truncation is rejected'
  );
  equal(counter.calls, beforeTruncated, 'truncation is rejected before KDF');

  const huge = Buffer.alloc(vault.MAX_ENVELOPE_BYTES + 1);
  const beforeHuge = counter.calls;
  throws(
    () => codec.openPayload(huge, 'app', password),
    vault.VaultFormatError,
    'oversized envelope is rejected'
  );
  equal(counter.calls, beforeHuge, 'oversized envelope is rejected before KDF');

  password.fill(0);
  wrong.fill(0);
}

function testCanonicalPayloadAndLimits() {
  const encoded = vault._testing.encodePayload('app', { APP_NAME: 'CV Collector' });
  const canonicalText = encoded.toString('utf8');
  check(
    canonicalText.startsWith(
      '{"schema":"cv-vault-payload-v1","kind":"app","values":{"APP_NAME":'
    ),
    'payload has an exact canonical schema'
  );
  const decoded = vault._testing.decodePayload('app', encoded);
  equal(decoded.APP_NAME, 'CV Collector', 'canonical payload decodes');

  const nonCanonical = Buffer.from(` ${canonicalText}`, 'utf8');
  throws(
    () => vault._testing.decodePayload('app', nonCanonical),
    vault.VaultPayloadError,
    'non-canonical whitespace is rejected'
  );

  const extraOuter = Buffer.from(
    '{"schema":"cv-vault-payload-v1","kind":"app","values":{},"extra":true}',
    'utf8'
  );
  throws(
    () => vault._testing.decodePayload('app', extraOuter),
    vault.VaultPayloadError,
    'extra outer payload field is rejected'
  );

  const duplicate = Buffer.from(
    '{"schema":"cv-vault-payload-v1","kind":"app","values":{"PORT":"1","PORT":"2"}}',
    'utf8'
  );
  throws(
    () => vault._testing.decodePayload('app', duplicate),
    vault.VaultPayloadError,
    'duplicate JSON setting is rejected by canonical check'
  );

  const wrongPayloadKind = Buffer.from(
    '{"schema":"cv-vault-payload-v1","kind":"admin","values":{}}',
    'utf8'
  );
  throws(
    () => vault._testing.decodePayload('app', wrongPayloadKind),
    vault.VaultPayloadError,
    'payload/header purpose mismatch is rejected'
  );

  const large = { APP_NAME: 'x'.repeat(vault.MAX_PLAINTEXT_BYTES) };
  throws(
    () => vault._testing.encodePayload('app', large),
    vault.VaultPayloadError,
    'oversized plaintext is rejected'
  );
  encoded.fill(0);
}

class FakeTty extends EventEmitter {
  constructor() {
    super();
    this.isTTY = true;
    this.isRaw = false;
    this.paused = true;
    this.rawTransitions = [];
  }

  setRawMode(value) {
    this.isRaw = Boolean(value);
    this.rawTransitions.push(this.isRaw);
  }

  resume() {
    this.paused = false;
  }

  pause() {
    this.paused = true;
  }

  isPaused() {
    return this.paused;
  }
}

class FakeOutput {
  constructor() {
    this.text = '';
  }

  write(value) {
    this.text += value;
    return true;
  }
}

function feedWhenListening(stream, chunks) {
  function feed(index) {
    if (index === chunks.length) return;
    if (stream.listenerCount('data') === 0) {
      setImmediate(() => feed(index));
      return;
    }
    const chunk = Buffer.from(chunks[index]);
    setImmediate(() => {
      stream.emit('data', chunk);
      feed(index + 1);
    });
  }
  feed(0);
}

async function testPrompt() {
  const tty = new FakeTty();
  const output = new FakeOutput();
  feedWhenListening(tty, [
    Buffer.from('päss🙂x', 'utf8'),
    Buffer.from([0x7f]),
    Buffer.from('\r'),
    Buffer.from('päss🙂', 'utf8'),
    Buffer.from('\r'),
  ]);
  const secret = await promptSecret({
    prompt: 'One: ',
    confirm: true,
    confirmPrompt: 'Two: ',
    minBytes: 1,
    stdin: tty,
    stdout: output,
  });
  equal(secret.toString('utf8'), 'päss🙂', 'prompt supports Unicode and backspace');
  equal(output.text, 'One: \nTwo: \n', 'prompt writes no password characters or bullets');
  check(
    tty.rawTransitions.join(',') === 'true,false,true,false',
    'raw mode is restored after both prompts'
  );
  check(tty.paused, 'original paused state is restored');
  secret.fill(0);

  const mismatchTty = new FakeTty();
  feedWhenListening(mismatchTty, ['first password\r', 'second password\r']);
  await rejects(
    () =>
      promptSecret({
        confirm: true,
        stdin: mismatchTty,
        stdout: new FakeOutput(),
      }),
    SecretPromptMismatchError,
    'confirmation mismatch is rejected'
  );

  const cancelTty = new FakeTty();
  feedWhenListening(cancelTty, [Buffer.from([0x03])]);
  await rejects(
    () =>
      promptSecret({
        stdin: cancelTty,
        stdout: new FakeOutput(),
      }),
    SecretPromptCancelledError,
    'Ctrl+C cancels password entry'
  );

  await rejects(
    () =>
      promptSecret({
        stdin: { isTTY: false },
        stdout: new FakeOutput(),
      }),
    (error) => error.code === 'ERR_SECRET_PROMPT_NOT_TTY',
    'non-TTY input fails closed'
  );

  const clearTty = new FakeTty();
  feedWhenListening(clearTty, ['discard', Buffer.from([0x15]), 'keep\r']);
  const cleared = await promptSecret({
    stdin: clearTty,
    stdout: new FakeOutput(),
  });
  equal(cleared.toString(), 'keep', 'Ctrl+U clears the current input');
  cleared.fill(0);
}

function testProductionScryptOnce() {
  // One real round trip prevents a fast injected test KDF from masking an
  // unsupported/misconfigured scrypt invocation, while keeping this suite
  // practical for repeated local runs.
  const password = Buffer.from('production-profile-test-password');
  const envelope = vault.sealPayload('admin', sampleAdmin(), password);
  const opened = vault.openPayload(envelope, 'admin', password);
  equal(opened.DB_ADMIN_USER, sampleAdmin().DB_ADMIN_USER, 'production scrypt round trip works');
  password.fill(0);
}

async function main() {
  testRoundTripsAndSchema();
  testAuthenticationAndPreKdfValidation();
  testCanonicalPayloadAndLimits();
  await testPrompt();
  testProductionScryptOnce();
  console.log(`Vault format/prompt tests passed (${assertions} assertions).`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
