/**
 * storage.js
 * ---------------------------------------------------------------------------
 * Putting CV files on disk and reading them back - now ENCRYPTED at rest.
 *
 * DESIGN DECISION: files on disk, facts in MySQL.
 *   We could store the bytes in a MySQL BLOB column, and some projects do. We do
 *   not, because it makes every backup enormous, pushes megabytes through the
 *   database connection on each request, and MySQL is simply worse at streaming
 *   bytes than the filesystem is. The database stores the *record* (who, when,
 *   what name, what size, what fingerprint); the disk stores the bytes.
 *
 * WHAT ENCRYPTION CHANGES HERE.
 *   Encrypting the database rows but leaving the CVs readable on disk would be
 *   close to pointless - the CV contains the name, the email, the phone number,
 *   the address and the employment history. It is by far the most sensitive thing
 *   in this system. Anyone who can read the uploads folder (a stolen backup, a
 *   misconfigured share, a compromised account) would have everything.
 *
 *   So every file is encrypted before it touches the disk. On-disk layout:
 *
 *     [ 6 bytes magic ][ 16 bytes IV ][ AES-256-CBC ciphertext ][ 32 byte HMAC ]
 *
 *   Self-contained on purpose: `uploads/` plus ENCRYPTION_KEY is enough to
 *   recover every CV even if the database is lost entirely. See src/crypto.js.
 *
 *   Cost: 54 bytes of overhead plus up to 15 bytes of padding per file, and the
 *   files are no longer directly openable - you must go through the app (or
 *   scripts/decrypt-file.js) to read one. That is the point.
 */

'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const config = require('./config');
const cryptoModule = require('./crypto');

/**
 * Create the uploads folder if it does not exist.
 * `recursive: true` also means "do not error if it is already there", so this is
 * safe to call on every startup.
 */
async function ensureUploadDir() {
  await fs.mkdir(config.upload.dir, { recursive: true });
  return config.upload.dir;
}

/**
 * Build the name we will actually use on disk.
 *
 * Format:  <yyyy-mm-dd>_<32 random hex chars><ext>
 *   e.g.   2026-07-26_9f3c1ab8...d41e.pdf
 *
 * WHY NOT KEEP THE USER'S FILENAME? Three separate hazards, all closed here:
 *
 *   1. COLLISION - half the world names their CV "resume.pdf". Two uploads would
 *      silently overwrite each other and one candidate's CV vanishes.
 *      128 bits of randomness makes a clash effectively impossible.
 *
 *   2. PATH TRAVERSAL - a crafted name like "../../src/server.js" would, if
 *      pasted into a path, escape the uploads folder and overwrite our own
 *      source code. Because we generate the entire name ourselves, there is no
 *      user input in the path at all. The vulnerability cannot exist.
 *
 *   3. HOSTILE / INVALID NAMES - Windows reserves CON, PRN, AUX, NUL, COM1..9
 *      and forbids : * ? " < > |. A name that is fine on the uploader's Mac can
 *      be unwritable on this server. Ours is always valid.
 *
 * NOTE: the extension is kept in the generated name even though the file's
 * contents are encrypted. It is metadata that reveals nothing about the person,
 * and it makes the uploads folder navigable when you are debugging.
 *
 * randomBytes (not Math.random) because it is a cryptographically secure source
 * - the names are unguessable, so nobody can enumerate the uploads folder by
 * trying likely filenames.
 */
function generateStoredFilename(extension) {
  const now = new Date();
  const datePart = [
    now.getFullYear(),
    String(now.getMonth() + 1).padStart(2, '0'),
    String(now.getDate()).padStart(2, '0'),
  ].join('-');
  const randomPart = crypto.randomBytes(16).toString('hex'); // 32 hex chars
  return `${datePart}_${randomPart}${extension}`;
}

/**
 * A keyed fingerprint of the file's PLAINTEXT bytes, for duplicate detection.
 *
 * Delegates to crypto.js. Note it fingerprints the plaintext, NOT the ciphertext
 * - and it has to. Every encryption uses a fresh random IV, so the same CV
 * encrypts to different bytes every time; a fingerprint of the ciphertext would
 * never match anything and duplicate detection would silently stop working.
 */
function fingerprint(buffer) {
  return cryptoModule.contentFingerprint(config.encryption.keys, buffer);
}

/**
 * Encrypt a buffer and write it to the uploads folder, durably.
 *
 * @returns {{fullPath, encryptedSize, plaintextSize, macHex}}
 *
 * Three deliberate choices:
 *
 *   ENCRYPT FIRST, then write. The plaintext never reaches the disk at all - not
 *              even briefly. Writing it and encrypting in place afterwards would
 *              leave the original bytes recoverable from free space.
 *
 *   flag 'wx'  -> "create for writing, but FAIL if the path already exists."
 *              The default 'w' would truncate an existing file. With 'wx', the
 *              impossible-but-catastrophic case of a filename collision becomes
 *              a loud error instead of silent data loss.
 *
 *   handle.sync() -> forces the operating system to flush its write cache to the
 *              physical disk (an fsync). Without it, writeFile can return "done"
 *              while the bytes are still only in RAM. If the machine lost power
 *              right then, MySQL would hold a row pointing at a file that does
 *              not exist. Calling sync() before we COMMIT the transaction means
 *              the file is genuinely on disk by the time the row becomes
 *              permanent.
 */
async function writeEncryptedFile(storedFilename, plaintextBuffer) {
  const sealed = cryptoModule.encryptFile(config.encryption.keys, plaintextBuffer);

  const fullPath = path.join(config.upload.dir, storedFilename);
  const handle = await fs.open(fullPath, 'wx');
  try {
    await handle.writeFile(sealed.blob);
    await handle.sync();
  } finally {
    await handle.close();
  }

  return {
    fullPath,
    encryptedSize: sealed.blob.length,
    plaintextSize: plaintextBuffer.length,
    macHex: sealed.macHex,
  };
}

/**
 * Read a stored file and decrypt it back to the original bytes.
 *
 * The HMAC is verified inside crypto.decryptFile BEFORE decryption is attempted.
 * If the file has been modified or the key is wrong, it throws rather than
 * returning garbage - which is exactly what you want. Silently serving corrupted
 * output is worse than an error.
 *
 * @param {string} storedFilename
 * @param {string} [expectedMacHex] The MAC recorded in the database when this
 *        file was written. Supplying it adds a second, independent check: the
 *        file's own embedded MAC proves it has not been altered, and comparing
 *        against the database's copy proves this is the SAME file that row
 *        refers to - so swapping one valid encrypted file for another is caught
 *        too.
 */
async function readDecryptedFile(storedFilename, expectedMacHex) {
  const fullPath = resolveStoredPath(storedFilename);
  const blob = await fs.readFile(fullPath);

  if (expectedMacHex) {
    const actualMacHex = blob.subarray(blob.length - 32).toString('hex');
    if (!cryptoModule.macMatches(expectedMacHex, actualMacHex)) {
      throw new Error(
        `File integrity check failed for ${storedFilename}: the file on disk is not ` +
          `the one this database row refers to. It may have been replaced.`
      );
    }
  }

  return cryptoModule.decryptFile(config.encryption.keys, blob);
}

/**
 * Delete a stored file, ignoring "it was not there anyway".
 *
 * Used to clean up when the database transaction fails after we wrote the file.
 * ENOENT means already gone, which is the state we wanted - not an error.
 */
async function deleteQuietly(storedFilename) {
  if (!storedFilename) return;
  try {
    await fs.unlink(path.join(config.upload.dir, storedFilename));
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error(`[storage] Could not delete ${storedFilename}:`, err.message);
    }
  }
}

/**
 * Turn a stored_filename from the database into a safe absolute path, or throw.
 *
 * "But the value came from our own database, why check it?" Because this function
 * is the one place a path gets built, and it should be safe no matter who calls
 * it or what future code passes in. If a bug ever let user input reach a
 * `stored_filename` column, this check is what stops it becoming a "read any file
 * on the server" vulnerability - the attacker's goal being something like
 * `../../.env` to steal your database password and, now, your encryption key.
 *
 * The check itself: resolve to an absolute path, then confirm it really sits
 * inside the uploads directory. `startsWith(dir)` alone is not enough -
 * "/data/uploads-evil" starts with "/data/uploads" - so we require the separator.
 */
function resolveStoredPath(storedFilename) {
  const name = String(storedFilename || '');

  // Reject anything that even looks like a path rather than a bare filename.
  if (name === '' || name.includes('/') || name.includes('\\') || name.includes('\0')) {
    throw new Error('Invalid stored filename.');
  }

  const fullPath = path.resolve(config.upload.dir, name);
  const dirWithSep = config.upload.dir.endsWith(path.sep)
    ? config.upload.dir
    : config.upload.dir + path.sep;

  if (!fullPath.startsWith(dirWithSep)) {
    throw new Error('Refusing to read a path outside the uploads directory.');
  }
  return fullPath;
}

/**
 * Make a filename safe to put in a Content-Disposition header when the browser
 * downloads a CV.
 *
 * Why this matters: that header is a place where a crafted filename can inject
 * extra HTTP directives. A name containing a quote or a newline could break out
 * of the header value (a "response splitting" attack). We therefore strip quotes,
 * backslashes, control characters and path separators, and cap the length. We
 * also send a UTF-8 version via filename* so non-English names survive (see
 * routes/admin.js).
 *
 * Note this runs on the DECRYPTED original filename, so it is user-supplied text
 * again by the time it gets here. Encryption protects data at rest; it does not
 * make the value trustworthy.
 */
function safeDownloadName(originalFilename, fallbackExtension = '') {
  const cleaned = String(originalFilename || '')
    .replace(/[ -]/g, '') // control characters, incl. CR/LF
    .replace(/[/\\]/g, '_') // path separators
    .replace(/["]/g, '') // quotes that would close the header value
    .trim()
    .slice(0, 150);

  return cleaned === '' ? `resume${fallbackExtension}` : cleaned;
}

module.exports = {
  ensureUploadDir,
  generateStoredFilename,
  fingerprint,
  writeEncryptedFile,
  readDecryptedFile,
  deleteQuietly,
  resolveStoredPath,
  safeDownloadName,
};
