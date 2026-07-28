/**
 * keystore.js
 * ---------------------------------------------------------------------------
 * The AES-256 master key is not stored anywhere. It is RECONSTRUCTED at startup
 * from two independent databases, and exists only in this process's memory.
 *
 * Nothing in .env, nothing in the source, nothing on disk holds the key.
 *
 * ===========================================================================
 *  THE SCHEME
 * ===========================================================================
 * Let K be the 32-byte master key.
 *
 *   SPLIT THE MASTER          mA = 32 random bytes
 *                             mB = K XOR mA          so  K = mA XOR mB
 *
 *   SPLIT A WRAPPING KEY      wA = 32 random bytes
 *                             wB = W XOR wA          so  W = wA XOR wB
 *
 *   STORE THEM CROSSED        database A holds:  AES-256-GCM_W(mA)  and  wB
 *                             database B holds:  AES-256-GCM_W(mB)  and  wA
 *
 * Reconstruction needs both databases: W = wA XOR wB, then decrypt mA and mB,
 * then K = mA XOR mB.
 *
 * ===========================================================================
 *  WHY XOR AND NOT "THE FIRST 16 BYTES IN ONE, THE LAST 16 IN THE OTHER"
 * ===========================================================================
 * Cutting the key in half is the obvious approach and it is materially weaker.
 * Half of a 256-bit key is 128 known bits: the holder of one half no longer faces
 * AES-256, they face AES-128 with a known prefix. Still infeasible today, but the
 * design has quietly thrown away half its margin, and it has told the holder of
 * one half something TRUE about the key.
 *
 * With an XOR split, mA is uniformly random and independent of K, and mB is K
 * masked by it. One share alone is not "hard to use" - it carries ZERO
 * information about K, in the information-theoretic sense. It is a one-time pad,
 * which is the only encryption with a proof rather than an assumption behind it.
 * Same storage, same simplicity, strictly stronger. There is no reason to prefer
 * halving.
 *
 * ===========================================================================
 *  WHY THE WRAPPING KEY IS ALSO SPLIT, AND CROSSED
 * ===========================================================================
 * The requirement was that the shares are stored ENCRYPTED. That immediately
 * raises the usual question: encrypted under what, and where does THAT key live?
 * If the answer were ".env", nothing would have been achieved - the whole point is
 * that .env holds no key material.
 *
 * Crossing the wrapping-key shares answers it without any circularity:
 *
 *   * Database A holds ciphertext it cannot decrypt, because it holds wB and needs
 *     wA, which lives in B.
 *   * Database B holds ciphertext it cannot decrypt, for the mirror-image reason.
 *
 * So an attacker who fully owns ONE database gets two useless objects: a share of
 * a wrapping key, and a ciphertext that share cannot open. They must compromise
 * both, independently. That is the property the two-database design was for, and
 * it now holds at both layers rather than one.
 *
 * ===========================================================================
 *  WHAT THIS DOES NOT PROTECT AGAINST - stated plainly
 * ===========================================================================
 * The application must be able to reach both databases unattended, so it holds
 * credentials for both, and those credentials are in .env. Anyone who obtains
 * .env AND can reach both databases over the network can reconstruct the key.
 *
 * The key is not in .env. The ability to fetch it is. That is a real and useful
 * difference - it is what makes "two databases on two networks" meaningful, and it
 * is why the two accounts are separate and each can read only its own schema - but
 * it is not the same as the key being unobtainable, and it should not be described
 * as though it were.
 *
 * The genuine gain: no single database dump, no single backup, no single stolen
 * disk, and no single compromised database account yields anything at all.
 */

'use strict';

const crypto = require('node:crypto');
const mysql = require('mysql2/promise');

/** AES-256-GCM for the shares. */
const WRAP_ALGORITHM = 'aes-256-gcm';

/** 32 bytes = 256 bits, for both the master key and the wrapping key. */
const KEY_BYTES = 32;

/**
 * GCM nonce length. 12 bytes is the value the mode is specified around: it is
 * used directly as the initial counter block, so any other length forces an extra
 * GHASH step and buys nothing.
 */
const NONCE_BYTES = 12;

const TAG_BYTES = 16;

const FORMAT_VERSION = 1;

/**
 * Additional authenticated data, per share.
 *
 * GCM authenticates the AAD without encrypting it, so binding each ciphertext to
 * its own label means share A's ciphertext CANNOT be decrypted as share B - the
 * tag check fails. Without this, an attacker with write access to both databases
 * could swap the two rows and the reconstruction would silently produce
 * mB XOR mA, which is the same value: K. Harmless in that particular case, but the
 * general principle holds - a ciphertext should only ever be usable in the exact
 * position it was created for.
 */
function aadFor(label) {
  return Buffer.from(`cv-collector/key-share/v${FORMAT_VERSION}:${label}`, 'utf8');
}

/** XOR two equal-length buffers. */
function xorBuffers(left, right) {
  if (left.length !== right.length) {
    throw new Error(
      `Cannot XOR buffers of different lengths (${left.length} vs ${right.length}). ` +
        'A key share is the wrong size, which means the stored data is corrupt.'
    );
  }
  const out = Buffer.allocUnsafe(left.length);
  for (let i = 0; i < left.length; i += 1) out[i] = left[i] ^ right[i];
  return out;
}

/**
 * A value that proves the reconstructed key is the RIGHT key.
 *
 * Without this, a wrong reconstruction - one stale share, a restored backup from
 * the wrong day - shows up much later as "everything fails to decrypt", or worse,
 * as an application that starts happily and then writes new rows under a key
 * nothing else uses. Comparing one HMAC at startup turns that into an immediate,
 * named error.
 *
 * It is an HMAC keyed BY the reconstructed key rather than a hash OF it. A plain
 * SHA-256 of the key would be a value that confirms a guess, which is exactly what
 * you do not want stored next to the ciphertext it protects.
 */
function keyCheckValue(masterKey) {
  return crypto
    .createHmac('sha256', masterKey)
    .update(`cv-collector/key-check/v${FORMAT_VERSION}`, 'utf8')
    .digest('hex');
}

/* ===========================================================================
 * GENERATE - used once, by scripts/keystore-init.js
 * ======================================================================== */

/**
 * Produce everything the two databases need to hold, for a brand-new master key.
 *
 * The master key is returned as well so the caller can verify a round trip before
 * committing anything. It must not be persisted.
 *
 * @param {Buffer} [existingKey] Re-split an existing key instead of generating a
 *        new one. Used when moving a key that already has data encrypted under it
 *        out of .env and into the split store - that migration must not change the
 *        key, or every existing row becomes unreadable.
 */
function generateShares(existingKey = null) {
  const masterKey = existingKey || crypto.randomBytes(KEY_BYTES);
  if (masterKey.length !== KEY_BYTES) {
    throw new Error(`The master key must be exactly ${KEY_BYTES} bytes.`);
  }

  /* The master split. mA is uniform random; mB carries K masked by it. Which one
   * is "the real half" is a meaningless question, and that is the point. */
  const mA = crypto.randomBytes(KEY_BYTES);
  const mB = xorBuffers(masterKey, mA);

  // The wrapping key, split the same way.
  const wrappingKey = crypto.randomBytes(KEY_BYTES);
  const wA = crypto.randomBytes(KEY_BYTES);
  const wB = xorBuffers(wrappingKey, wA);

  const seal = (share, label) => {
    const iv = crypto.randomBytes(NONCE_BYTES);
    const cipher = crypto.createCipheriv(WRAP_ALGORITHM, wrappingKey, iv, {
      authTagLength: TAG_BYTES,
    });
    cipher.setAAD(aadFor(label));
    const ct = Buffer.concat([cipher.update(share), cipher.final()]);
    return { ct, iv, tag: cipher.getAuthTag() };
  };

  const sealedA = seal(mA, 'A');
  const sealedB = seal(mB, 'B');
  const check = keyCheckValue(masterKey);

  /* CROSSED: the row in database A carries wB, not wA. So A cannot build the
   * wrapping key from its own contents, and neither can B. */
  const rows = {
    A: {
      label: 'A',
      formatVersion: FORMAT_VERSION,
      masterShareCt: sealedA.ct,
      masterShareIv: sealedA.iv,
      masterShareTag: sealedA.tag,
      kekShare: wB,
      keyCheck: check,
    },
    B: {
      label: 'B',
      formatVersion: FORMAT_VERSION,
      masterShareCt: sealedB.ct,
      masterShareIv: sealedB.iv,
      masterShareTag: sealedB.tag,
      kekShare: wA,
      keyCheck: check,
    },
  };

  // Scrub the intermediates. Partial, since the caller still holds masterKey, but
  // there is no reason for the wrapping key to outlive this function.
  wrappingKey.fill(0);

  return { masterKey, rows, keyCheck: check };
}

/* ===========================================================================
 * RECONSTRUCT - used at every startup
 * ======================================================================== */

/**
 * Rebuild the master key from the two stored rows.
 *
 * @param {object} rowA the row read from database A
 * @param {object} rowB the row read from database B
 * @returns {Buffer} the 32-byte master key
 */
function reconstruct(rowA, rowB) {
  if (!rowA || !rowB) {
    throw new Error(
      'Both key-share databases must be readable. ' +
        `Share A: ${rowA ? 'present' : 'MISSING'}. Share B: ${rowB ? 'present' : 'MISSING'}. ` +
        'Neither share is usable on its own - by design.'
    );
  }

  for (const [label, row] of [['A', rowA], ['B', rowB]]) {
    if (row.format_version !== FORMAT_VERSION) {
      throw new Error(
        `Key share ${label} is format version ${row.format_version}, but this build ` +
          `understands version ${FORMAT_VERSION}.`
      );
    }
  }

  /* The labels must be the ones expected, or the two databases have been swapped -
   * pointing SHARE_A_* at the B database and vice versa. That produces a confusing
   * authentication failure below; naming it here is far more useful. */
  if (rowA.label !== 'A' || rowB.label !== 'B') {
    throw new Error(
      `The key-share databases appear to be swapped: the A connection returned ` +
        `share "${rowA.label}" and the B connection returned share "${rowB.label}". ` +
        'Check SHARE_A_* and SHARE_B_* in .env.'
    );
  }

  /* THE CROSS. A stores wB and B stores wA, so the wrapping key only exists once
   * both rows are in hand. */
  const wrappingKey = xorBuffers(
    Buffer.from(rowB.kek_share),
    Buffer.from(rowA.kek_share)
  );

  const open = (row, label) => {
    const decipher = crypto.createDecipheriv(
      WRAP_ALGORITHM,
      wrappingKey,
      Buffer.from(row.master_share_iv),
      { authTagLength: TAG_BYTES }
    );
    decipher.setAAD(aadFor(label));
    decipher.setAuthTag(Buffer.from(row.master_share_tag));
    try {
      return Buffer.concat([
        decipher.update(Buffer.from(row.master_share_ct)),
        decipher.final(),
      ]);
    } catch {
      /* GCM's final() throws when the tag does not match. That is one of: a
       * modified row, mismatched shares from two different generations, or the
       * databases being swapped. It is never "the wrong password", because there is
       * no password - so the message must not suggest one. */
      throw new Error(
        `Key share ${label} failed authentication. The row has been modified, or the ` +
          'two databases hold shares from different generations - for instance if one ' +
          'was restored from a backup and the other was not. Both must come from the ' +
          'same run of: npm run keystore:init'
      );
    }
  };

  const mA = open(rowA, 'A');
  const mB = open(rowB, 'B');
  wrappingKey.fill(0);

  const masterKey = xorBuffers(mA, mB);
  mA.fill(0);
  mB.fill(0);

  /* Confirm it is the right key before handing it back. Both rows carry the same
   * check value, and they must agree with each other as well as with the result -
   * disagreement means the two stores are from different generations. */
  if (rowA.key_check !== rowB.key_check) {
    masterKey.fill(0);
    throw new Error(
      'The two key-share databases carry different key-check values, so they hold ' +
        'shares of two DIFFERENT master keys. Reconstruction was refused rather than ' +
        'producing a key that would silently fail to decrypt existing data.'
    );
  }

  const expected = Buffer.from(rowA.key_check, 'hex');
  const actual = Buffer.from(keyCheckValue(masterKey), 'hex');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    masterKey.fill(0);
    throw new Error(
      'The reconstructed key does not match the stored key-check value. The shares ' +
        'are corrupt or mismatched. Refusing to start with a key that would write ' +
        'data nothing else can read.'
    );
  }

  return masterKey;
}

/* ===========================================================================
 * READING THE TWO DATABASES
 * ======================================================================== */

const SHARE_COLUMNS =
  'label, format_version, master_share_ct, master_share_iv, master_share_tag, ' +
  'kek_share, key_check';

/**
 * Read one share row over its own dedicated connection.
 *
 * A separate connection per store, with separate credentials, is the whole design:
 * the account that can read share A has no privilege of any kind on the schema
 * holding share B. Sharing one connection would collapse that into a single
 * credential and undo it.
 */
async function readShare(connectionSettings, storeLabel) {
  let conn;
  try {
    conn = await mysql.createConnection({
      host: connectionSettings.host,
      port: connectionSettings.port,
      user: connectionSettings.user,
      password: connectionSettings.password,
      database: connectionSettings.database,
      connectTimeout: 10_000,
      multipleStatements: false,
    });
  } catch (err) {
    throw new Error(
      `Key-share store ${storeLabel} is unreachable at ` +
        `${connectionSettings.host}:${connectionSettings.port}/${connectionSettings.database} ` +
        `(${err.code || err.message}).\n` +
        '  The master key cannot be reconstructed without BOTH stores, so the ' +
        'application will not start.\n' +
        '  The two stores are ordinary user-run MySQL processes on this machine, not\n' +
        '  Windows services, so nothing restarts them automatically after a kill:\n' +
        '      D:\\keyshare-servers\\start-keyshare-servers.cmd\n' +
        '  Their own error logs are D:\\keyshare-servers\\<a|b>\\log\\error.log.\n' +
        '  If instead they are the Docker containers from docker-compose.yml, note\n' +
        '  that every compose command in this project needs its env file:\n' +
        '      docker compose --env-file .env.docker ps'
    );
  }

  try {
    const [rows] = await conn.execute(
      `SELECT ${SHARE_COLUMNS} FROM key_share WHERE id = 1`
    );
    if (rows.length === 0) {
      throw new Error(
        `Key-share store ${storeLabel} has no share row. Provision both stores with: ` +
          'npm run keystore:init'
      );
    }
    return rows[0];
  } finally {
    await conn.end().catch(() => {});
  }
}

/**
 * Fetch both shares and reconstruct the master key.
 *
 * The two reads run CONCURRENTLY, which is not merely an optimisation: doing them
 * in sequence would make the second store's latency observable only after the first
 * succeeded, and a failure of the first would mean the second was never contacted -
 * so a monitoring check could not tell "B is down" from "A is down".
 */
async function loadMasterKey(settings) {
  const [rowA, rowB] = await Promise.all([
    readShare(settings.a, 'A'),
    readShare(settings.b, 'B'),
  ]);
  return reconstruct(rowA, rowB);
}

module.exports = {
  generateShares,
  reconstruct,
  readShare,
  loadMasterKey,
  keyCheckValue,
  xorBuffers,
  WRAP_ALGORITHM,
  KEY_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  FORMAT_VERSION,
  SHARE_COLUMNS,
};
