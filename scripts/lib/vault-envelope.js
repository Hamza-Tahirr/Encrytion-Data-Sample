/**
 * Password-encrypted configuration vault.
 *
 * The envelope is deliberately small and rigid.  Version 1 is:
 *
 *   0..7    magic "CVVAULT\0"
 *   8       version (1)
 *   9       kind (1 = app, 2 = admin)
 *   10      KDF (1 = scrypt)
 *   11      cipher (1 = AES-256-GCM)
 *   12..13  flags (must be zero)
 *   14      log2(N) (17)
 *   15      reserved (must be zero)
 *   16..19  scrypt r (8)
 *   20..23  scrypt p (1)
 *   24      salt length (32)
 *   25      nonce length (12)
 *   26      authentication-tag length (16)
 *   27      reserved (must be zero)
 *   28..31  ciphertext length
 *   32..    salt || nonce || ciphertext || authentication tag
 *
 * The domain separator, complete header, salt, and nonce are authenticated as
 * AES-GCM additional data.  Parsing rejects every unsupported field and the
 * complete length before running the deliberately expensive KDF.
 */

'use strict';

const crypto = require('node:crypto');

const MAGIC = Buffer.from([0x43, 0x56, 0x56, 0x41, 0x55, 0x4c, 0x54, 0x00]);
const DOMAIN = Buffer.from('CV Collector password vault envelope v1\0', 'utf8');

const VERSION = 1;
const HEADER_BYTES = 32;
const SALT_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

const KDF_ID_SCRYPT = 1;
const CIPHER_ID_AES_256_GCM = 1;
const SCRYPT_LOG_N = 17;
const SCRYPT_N = 2 ** SCRYPT_LOG_N;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 256 * 1024 * 1024;

const MIN_PASSWORD_BYTES = 16;
const MAX_PASSWORD_BYTES = 1024;
const MAX_PLAINTEXT_BYTES = 128 * 1024;
const MAX_ENVELOPE_BYTES = 256 * 1024;

const PAYLOAD_SCHEMA = 'cv-vault-payload-v1';

const APP_KEY_ALLOWLIST = Object.freeze([
  'PORT',
  'NODE_ENV',
  'DB_HOST',
  'DB_PORT',
  'DB_USER',
  'DB_PASSWORD',
  'DB_NAME',
  'DB_CONNECTION_LIMIT',
  'UPLOAD_DIR',
  'MAX_UPLOAD_MB',
  'ENCRYPTION_KEY',
  'ENCRYPTION_ENABLED',
  'APP_NAME',
  'SMTP_HOST',
  'SMTP_PORT',
  'SMTP_USER',
  'SMTP_PASSWORD',
  'SMTP_FROM',
  'OTP_TTL_MINUTES',
  'OTP_MAX_ATTEMPTS',
  'OTP_RESEND_COOLDOWN_SECONDS',
  'OTP_MAX_REQUESTS_PER_WINDOW',
  'OTP_REQUEST_WINDOW_MINUTES',
  'AUTHORIZED_USERS',
  'TEST_ALLOWED_EMAIL',
  'SESSION_TTL_HOURS',
  'SESSION_EPOCH',
  'RATE_LIMIT_MAX',
  'RATE_LIMIT_WINDOW_MINUTES',
  // Used only by the isolated test harness.  Production config rejects it.
  'CV_TEST_PROJECT_ROOT',
]);

const ADMIN_KEY_ALLOWLIST = Object.freeze([
  'DB_ADMIN_USER',
  'DB_ADMIN_PASSWORD',
]);

const KIND_TO_ID = Object.freeze({
  app: 1,
  admin: 2,
});

const ID_TO_KIND = Object.freeze({
  1: 'app',
  2: 'admin',
});

class VaultError extends Error {
  constructor(message, code, options) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

class VaultFormatError extends VaultError {
  constructor(options) {
    super('Invalid vault envelope.', 'ERR_VAULT_FORMAT', options);
  }
}

class VaultAuthenticationError extends VaultError {
  constructor(options) {
    super('Vault authentication failed.', 'ERR_VAULT_AUTH', options);
  }
}

class VaultKindError extends VaultError {
  constructor(options) {
    super('Vault purpose does not match the requested configuration.', 'ERR_VAULT_KIND', options);
  }
}

class VaultPayloadError extends VaultError {
  constructor(message = 'Invalid vault payload.', options) {
    super(message, 'ERR_VAULT_PAYLOAD', options);
  }
}

class VaultPasswordError extends VaultError {
  constructor(message, options) {
    super(message, 'ERR_VAULT_PASSWORD', options);
  }
}

function assertKind(kind) {
  if (!Object.prototype.hasOwnProperty.call(KIND_TO_ID, kind)) {
    throw new TypeError('Vault kind must be exactly "app" or "admin".');
  }
}

function allowlistFor(kind) {
  assertKind(kind);
  return kind === 'app' ? APP_KEY_ALLOWLIST : ADMIN_KEY_ALLOWLIST;
}

function isPlainRecord(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Validate and detach a values object.
 *
 * The returned object has no prototype, contains only allowlisted own data
 * properties, and is frozen.  This prevents inherited/property-getter tricks
 * from turning configuration parsing into code execution or prototype
 * pollution.
 */
function validatePayload(kind, values) {
  const allowlist = allowlistFor(kind);
  const allowed = new Set(allowlist);

  if (!isPlainRecord(values)) {
    throw new VaultPayloadError('Vault values must be a plain object.');
  }

  const ownKeys = Reflect.ownKeys(values);
  for (const key of ownKeys) {
    if (typeof key !== 'string' || !allowed.has(key)) {
      throw new VaultPayloadError('Vault payload contains an unsupported setting.');
    }

    const descriptor = Object.getOwnPropertyDescriptor(values, key);
    if (
      !descriptor ||
      !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
      !descriptor.enumerable
    ) {
      throw new VaultPayloadError('Vault settings must be enumerable data properties.');
    }
    if (typeof descriptor.value !== 'string') {
      throw new VaultPayloadError('Every vault setting value must be a string.');
    }
    if (descriptor.value.includes('\0')) {
      throw new VaultPayloadError('Vault setting values cannot contain NUL characters.');
    }
  }

  const clean = Object.create(null);
  // Canonical allowlist order makes the JSON representation unambiguous.
  for (const key of allowlist) {
    if (Object.prototype.hasOwnProperty.call(values, key)) {
      clean[key] = Object.getOwnPropertyDescriptor(values, key).value;
    }
  }
  return Object.freeze(clean);
}

function encodePayload(kind, values) {
  const clean = validatePayload(kind, values);
  const payload = {
    schema: PAYLOAD_SCHEMA,
    kind,
    values: clean,
  };
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  if (bytes.length > MAX_PLAINTEXT_BYTES) {
    bytes.fill(0);
    throw new VaultPayloadError('Vault payload is too large.');
  }
  return bytes;
}

function exactOwnStringKeys(value, expected) {
  if (!isPlainRecord(value)) {
    return false;
  }
  const keys = Reflect.ownKeys(value);
  return (
    keys.length === expected.length &&
    keys.every((key) => typeof key === 'string') &&
    expected.every((key) => Object.prototype.hasOwnProperty.call(value, key))
  );
}

function decodePayload(kind, plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new VaultPayloadError();
  }

  let parsed;
  try {
    parsed = JSON.parse(plaintext.toString('utf8'));
  } catch (error) {
    throw new VaultPayloadError(undefined, { cause: error });
  }

  if (
    !exactOwnStringKeys(parsed, ['schema', 'kind', 'values']) ||
    parsed.schema !== PAYLOAD_SCHEMA ||
    parsed.kind !== kind
  ) {
    throw new VaultPayloadError();
  }

  const clean = validatePayload(kind, parsed.values);

  // Only accept the one canonical encoding produced by this module.  Besides
  // ruling out duplicate JSON properties, this also makes schema evolution
  // explicit instead of silently accepting near-matches.
  const canonical = encodePayload(kind, clean);
  try {
    if (!canonical.equals(plaintext)) {
      throw new VaultPayloadError();
    }
  } finally {
    canonical.fill(0);
  }

  return clean;
}

function normalizePassword(password, forSealing) {
  let bytes;
  let owned = false;

  if (Buffer.isBuffer(password)) {
    bytes = password;
  } else if (password instanceof Uint8Array) {
    bytes = Buffer.from(password.buffer, password.byteOffset, password.byteLength);
  } else if (typeof password === 'string') {
    bytes = Buffer.from(password, 'utf8');
    owned = true;
  } else {
    throw new TypeError('Vault password must be a Buffer, Uint8Array, or string.');
  }

  const tooShort = bytes.length < (forSealing ? MIN_PASSWORD_BYTES : 1);
  if (tooShort || bytes.length > MAX_PASSWORD_BYTES) {
    if (owned) {
      bytes.fill(0);
    }
    if (forSealing) {
      throw new VaultPasswordError(
        `Vault password must contain ${MIN_PASSWORD_BYTES} to ${MAX_PASSWORD_BYTES} UTF-8 bytes.`
      );
    }
    throw new VaultAuthenticationError();
  }

  return { bytes, owned };
}

function deriveProductionKey(password, salt) {
  return crypto.scryptSync(password, salt, KEY_BYTES, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
}

function checkedDerivedKey(deriveKey, password, salt) {
  const key = deriveKey(password, salt);
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    if (Buffer.isBuffer(key)) {
      key.fill(0);
    }
    throw new Error('Vault key derivation did not return a 32-byte Buffer.');
  }
  return key;
}

function checkedRandomBytes(randomBytes, length) {
  const bytes = randomBytes(length);
  if (!Buffer.isBuffer(bytes) || bytes.length !== length) {
    if (Buffer.isBuffer(bytes)) {
      bytes.fill(0);
    }
    throw new Error(`Vault randomness source did not return ${length} bytes.`);
  }
  // Detach from a custom provider's mutable/shared storage.
  return Buffer.from(bytes);
}

function buildHeader(kind, ciphertextLength) {
  assertKind(kind);
  if (
    !Number.isSafeInteger(ciphertextLength) ||
    ciphertextLength < 1 ||
    ciphertextLength > MAX_PLAINTEXT_BYTES
  ) {
    throw new VaultPayloadError('Invalid vault ciphertext length.');
  }

  const header = Buffer.alloc(HEADER_BYTES);
  MAGIC.copy(header, 0);
  header.writeUInt8(VERSION, 8);
  header.writeUInt8(KIND_TO_ID[kind], 9);
  header.writeUInt8(KDF_ID_SCRYPT, 10);
  header.writeUInt8(CIPHER_ID_AES_256_GCM, 11);
  header.writeUInt16BE(0, 12);
  header.writeUInt8(SCRYPT_LOG_N, 14);
  header.writeUInt8(0, 15);
  header.writeUInt32BE(SCRYPT_R, 16);
  header.writeUInt32BE(SCRYPT_P, 20);
  header.writeUInt8(SALT_BYTES, 24);
  header.writeUInt8(NONCE_BYTES, 25);
  header.writeUInt8(TAG_BYTES, 26);
  header.writeUInt8(0, 27);
  header.writeUInt32BE(ciphertextLength, 28);
  return header;
}

/**
 * Parse and validate every cheap/structural property before password handling
 * or key derivation.  Returned slices refer to the caller-owned envelope.
 */
function parseEnvelope(envelope, expectedKind) {
  assertKind(expectedKind);
  const bytes = Buffer.isBuffer(envelope)
    ? envelope
    : envelope instanceof Uint8Array
      ? Buffer.from(envelope.buffer, envelope.byteOffset, envelope.byteLength)
      : null;

  if (
    !bytes ||
    bytes.length < HEADER_BYTES + SALT_BYTES + NONCE_BYTES + 1 + TAG_BYTES ||
    bytes.length > MAX_ENVELOPE_BYTES
  ) {
    throw new VaultFormatError();
  }

  if (
    !bytes.subarray(0, MAGIC.length).equals(MAGIC) ||
    bytes.readUInt8(8) !== VERSION ||
    bytes.readUInt8(10) !== KDF_ID_SCRYPT ||
    bytes.readUInt8(11) !== CIPHER_ID_AES_256_GCM ||
    bytes.readUInt16BE(12) !== 0 ||
    bytes.readUInt8(14) !== SCRYPT_LOG_N ||
    bytes.readUInt8(15) !== 0 ||
    bytes.readUInt32BE(16) !== SCRYPT_R ||
    bytes.readUInt32BE(20) !== SCRYPT_P ||
    bytes.readUInt8(24) !== SALT_BYTES ||
    bytes.readUInt8(25) !== NONCE_BYTES ||
    bytes.readUInt8(26) !== TAG_BYTES ||
    bytes.readUInt8(27) !== 0
  ) {
    throw new VaultFormatError();
  }

  const kind = ID_TO_KIND[bytes.readUInt8(9)];
  if (!kind) {
    throw new VaultFormatError();
  }
  if (kind !== expectedKind) {
    throw new VaultKindError();
  }

  const ciphertextLength = bytes.readUInt32BE(28);
  if (ciphertextLength < 1 || ciphertextLength > MAX_PLAINTEXT_BYTES) {
    throw new VaultFormatError();
  }

  const exactLength =
    HEADER_BYTES + SALT_BYTES + NONCE_BYTES + ciphertextLength + TAG_BYTES;
  if (exactLength !== bytes.length || exactLength > MAX_ENVELOPE_BYTES) {
    throw new VaultFormatError();
  }

  let offset = HEADER_BYTES;
  const header = bytes.subarray(0, HEADER_BYTES);
  const salt = bytes.subarray(offset, offset + SALT_BYTES);
  offset += SALT_BYTES;
  const nonce = bytes.subarray(offset, offset + NONCE_BYTES);
  offset += NONCE_BYTES;
  const ciphertext = bytes.subarray(offset, offset + ciphertextLength);
  offset += ciphertextLength;
  const tag = bytes.subarray(offset, offset + TAG_BYTES);

  return Object.freeze({
    kind,
    header,
    salt,
    nonce,
    ciphertext,
    tag,
  });
}

function createCodec({ deriveKey, randomBytes }) {
  if (typeof deriveKey !== 'function' || typeof randomBytes !== 'function') {
    throw new TypeError('Vault codec requires key derivation and randomness functions.');
  }

  function seal(kind, values, password) {
    assertKind(kind);
    const plaintext = encodePayload(kind, values);
    let passwordInfo;
    let salt;
    let nonce;
    let key;

    try {
      passwordInfo = normalizePassword(password, true);
      salt = checkedRandomBytes(randomBytes, SALT_BYTES);
      nonce = checkedRandomBytes(randomBytes, NONCE_BYTES);
      const header = buildHeader(kind, plaintext.length);
      key = checkedDerivedKey(deriveKey, passwordInfo.bytes, salt);

      const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, {
        authTagLength: TAG_BYTES,
      });
      const aad = Buffer.concat([DOMAIN, header, salt, nonce]);
      let ciphertext;
      let updatePart;
      let finalPart;
      try {
        cipher.setAAD(aad, { plaintextLength: plaintext.length });
        updatePart = cipher.update(plaintext);
        finalPart = cipher.final();
        ciphertext = Buffer.concat([updatePart, finalPart]);
      } finally {
        aad.fill(0);
        if (updatePart) updatePart.fill(0);
        if (finalPart) finalPart.fill(0);
      }

      const tag = cipher.getAuthTag();
      try {
        const envelope = Buffer.concat([header, salt, nonce, ciphertext, tag]);
        if (envelope.length > MAX_ENVELOPE_BYTES) {
          envelope.fill(0);
          throw new VaultPayloadError('Vault envelope is too large.');
        }
        return envelope;
      } finally {
        ciphertext.fill(0);
        tag.fill(0);
      }
    } finally {
      plaintext.fill(0);
      if (key) key.fill(0);
      if (salt) salt.fill(0);
      if (nonce) nonce.fill(0);
      if (passwordInfo?.owned) passwordInfo.bytes.fill(0);
    }
  }

  function open(envelope, expectedKind, password) {
    // This call performs every structural and parameter check before the KDF.
    const parsed = parseEnvelope(envelope, expectedKind);
    let passwordInfo;
    let key;
    let plaintext;
    let updatePart;
    let finalPart;

    try {
      passwordInfo = normalizePassword(password, false);
      key = checkedDerivedKey(deriveKey, passwordInfo.bytes, parsed.salt);

      const decipher = crypto.createDecipheriv('aes-256-gcm', key, parsed.nonce, {
        authTagLength: TAG_BYTES,
      });
      const aad = Buffer.concat([DOMAIN, parsed.header, parsed.salt, parsed.nonce]);
      try {
        decipher.setAAD(aad, { plaintextLength: parsed.ciphertext.length });
        decipher.setAuthTag(parsed.tag);
        updatePart = decipher.update(parsed.ciphertext);
        finalPart = decipher.final();
        plaintext = Buffer.concat([updatePart, finalPart]);
      } catch (error) {
        throw new VaultAuthenticationError({ cause: error });
      } finally {
        aad.fill(0);
        if (updatePart) updatePart.fill(0);
        if (finalPart) finalPart.fill(0);
      }

      try {
        return decodePayload(expectedKind, plaintext);
      } finally {
        plaintext.fill(0);
      }
    } finally {
      if (key) key.fill(0);
      if (passwordInfo?.owned) passwordInfo.bytes.fill(0);
    }
  }

  return Object.freeze({
    sealPayload: seal,
    openPayload: open,
  });
}

const productionCodec = createCodec({
  deriveKey: deriveProductionKey,
  randomBytes: crypto.randomBytes,
});

function sealPayload(kind, values, password) {
  return productionCodec.sealPayload(kind, values, password);
}

function openPayload(envelope, expectedKind, password) {
  return productionCodec.openPayload(envelope, expectedKind, password);
}

module.exports = Object.freeze({
  APP_KEY_ALLOWLIST,
  ADMIN_KEY_ALLOWLIST,
  MAGIC: Buffer.from(MAGIC),
  VERSION,
  HEADER_BYTES,
  SALT_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  SCRYPT_N,
  SCRYPT_R,
  SCRYPT_P,
  SCRYPT_MAXMEM,
  MIN_PASSWORD_BYTES,
  MAX_PASSWORD_BYTES,
  MAX_PLAINTEXT_BYTES,
  MAX_ENVELOPE_BYTES,
  VaultError,
  VaultFormatError,
  VaultAuthenticationError,
  VaultKindError,
  VaultPayloadError,
  VaultPasswordError,
  validatePayload,
  sealPayload,
  openPayload,
  // Explicitly test-only injection.  Production entry points above cannot
  // accept weaker KDF parameters or alternate randomness.
  _testing: Object.freeze({
    createCodec,
    encodePayload,
    decodePayload,
    parseEnvelope,
  }),
});
