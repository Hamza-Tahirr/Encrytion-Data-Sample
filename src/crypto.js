/**
 * crypto.js
 * ---------------------------------------------------------------------------
 * All encryption for this project lives here. Nothing else in the codebase
 * calls Node's crypto module for encryption - so if you want to audit how the
 * data is protected, this one file is the whole answer.
 *
 * ===========================================================================
 *  THE LIBRARY
 * ===========================================================================
 * We use Node's built-in `node:crypto`, which is a binding onto **OpenSSL** -
 * the open-source cryptographic library that also underpins nginx, curl,
 * Apache, Python and most of the internet. It is FIPS-validated, has decades of
 * review behind it, and is the reference implementation of AES.
 *
 * WHY NOT AN npm PACKAGE (crypto-js, node-forge, sjcl)?
 *   * They implement AES in pure JavaScript - slower, and without the
 *     constant-time guarantees that a native implementation gives you.
 *   * `crypto-js` in particular defaults to a weak, non-standard key derivation
 *     (EVP_BytesToKey with a single MD5 pass) and is the source of a great many
 *     insecure tutorials.
 *   * Every extra dependency is another supply-chain risk. This is the one area
 *     of an application where "no dependencies" is genuinely the safer answer.
 *   OpenSSL via node:crypto is both the best-audited option available AND
 *   already installed. There is nothing to add.
 *
 * ===========================================================================
 *  THE SCHEME
 * ===========================================================================
 *   Algorithm  : AES-256-CBC
 *   Key         : 32 bytes (256 bits), derived - see "KEY SEPARATION" below
 *   IV          : 16 random bytes, fresh for EVERY value encrypted
 *   Integrity   : HMAC-SHA256 over (iv || ciphertext), encrypt-then-MAC
 *   Lookup      : HMAC-SHA256 "blind index" for the columns we must search
 *
 * WHY CBC AND NOT GCM? GCM is the better mode - it authenticates the data for
 * you, in one step. We do not use it because **MySQL cannot decrypt GCM**.
 * MySQL's AES_DECRYPT supports only ECB and CBC. Since the requirement is to be
 * able to decrypt at the database level, CBC is the only interoperable choice.
 *
 * CBC on its own is MALLEABLE: an attacker who can write to the database can
 * flip bits in the ciphertext and change the decrypted plaintext in predictable
 * ways, and nothing would notice. That is a real weakness, so we close it
 * ourselves with an HMAC - see verifyRowMac(). This combination (AES-CBC +
 * HMAC-SHA256, encrypt-then-MAC) is a standard, well-understood construction;
 * it is what TLS 1.2 cipher suites used for years.
 *
 * ===========================================================================
 *  KEY SEPARATION (why one key becomes eleven)
 * ===========================================================================
 * The encrypted app vault holds ONE master key. From it we derive eleven separate sub-keys with
 * HKDF (RFC 5869), each labelled with its purpose:
 *
 *   ENCRYPTION key   -> encrypts field values and file contents
 *   BLIND-INDEX key  -> HMACs email addresses so they stay searchable
 *   MAC key          -> HMACs rows and files for tamper detection
 *   FINGERPRINT key  -> keyed hash of file contents, for duplicate detection
 *   SESSION key      -> signs login session cookies
 *   ALLOWLIST key    -> hashes the addresses permitted to log in
 *   OTP key          -> hashes the six-digit login codes
 *   AUDIT-ACTOR key  -> indexes audit actors without linking them to candidates
 *   AUDIT-CHAIN key  -> links audit log entries into a tamper-evident chain
 *   BACKUP key       -> encrypts backup archives
 *   BACKUP-MAC key   -> authenticates backup archives
 *
 * WHY NOT JUST USE THE SAME KEY FOR ALL OF THEM? Because reusing one key across
 * different algorithms is how subtle breaks happen. If the same key both
 * encrypts and MACs, certain constructions let an attacker use one operation as
 * an oracle for the other. The rule is: one key, one purpose. HKDF makes
 * following that rule free - the sub-keys are cryptographically independent, and
 * learning one tells you nothing about the master or the others.
 *
 * The ENCRYPTION key is the one you paste into MySQL for DB-level decryption.
 * Run `npm run keygen -- --show` to print it. Note that this means the MySQL
 * path can decrypt but cannot verify the MAC - see db/03_decrypt_at_db_level.sql.
 *
 * THAT LAST POINT IS WHY THE BACKUP KEY IS SEPARATE, and it is worth spelling
 * out. This project deliberately hands the ENCRYPTION sub-key to MySQL so that a
 * DBA can run AES_DECRYPT. If backups were sealed with that same key, everyone
 * you ever gave the MySQL key to could also decrypt every backup archive you
 * ever produced - including ones taken before they were given access. A separate
 * backup key means the MySQL decryption key does not open the backups.
 */

'use strict';

const crypto = require('node:crypto');

/* ===========================================================================
 * CONSTANTS
 * ======================================================================== */

/** AES-256 in CBC mode. The "256" is the KEY size; AES's block is always 128 bits. */
const CIPHER_ALGORITHM = 'aes-256-cbc';

/** 32 bytes = 256 bits. MySQL requires exactly this for aes-256-* or it folds the key. */
const KEY_BYTES = 32;

/** AES's block size is 128 bits, so a CBC initialisation vector is 16 bytes. */
const IV_BYTES = 16;

/** HMAC-SHA256 output: 32 bytes, or 64 hex characters. */
const MAC_HEX_LENGTH = 64;

/**
 * A version byte stored with encrypted files.
 *
 * Why bother? Because one day you will want to change algorithm - move to GCM,
 * or to a longer IV. Without a version marker you cannot tell old data from new
 * and must migrate everything at once, offline. With it, the decrypt path can
 * simply branch on the version and old and new data coexist. Costs one byte.
 */
const FORMAT_VERSION = 1;

/** Magic bytes at the start of every encrypted file, so `head` on a file makes
 *  it obvious what it is rather than looking like random corruption. */
const FILE_MAGIC = Buffer.from('CVENC\x01', 'ascii'); // 6 bytes

/* ===========================================================================
 * KEY LOADING AND DERIVATION
 * ======================================================================== */

/**
 * Parse the master key from its configuration representation into 32 raw bytes.
 *
 * Accepts either 64 hex characters or 44 base64 characters, because both are
 * common and it is friendlier than insisting on one.
 *
 * This function is deliberately strict. A key that is silently accepted at the
 * wrong length is the single most common way people end up with encryption that
 * looks fine and protects nothing.
 */
function parseMasterKey(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new Error(
      'ENCRYPTION_KEY is missing from the unlocked app vault.\n' +
        '  Generate one with:  npm run keygen'
    );
  }

  const value = raw.trim();
  let key;

  if (/^[0-9a-fA-F]{64}$/.test(value)) {
    key = Buffer.from(value, 'hex');
  } else if (/^[A-Za-z0-9+/]{43}=$/.test(value)) {
    key = Buffer.from(value, 'base64');
  } else {
    throw new Error(
      `ENCRYPTION_KEY is not a valid 256-bit key.\n` +
        `  Expected 64 hex characters or 44 base64 characters, got ${value.length} characters.\n` +
        `  Generate a correct one with:  npm run keygen`
    );
  }

  if (key.length !== KEY_BYTES) {
    throw new Error(
      `ENCRYPTION_KEY decoded to ${key.length} bytes; AES-256 needs exactly ${KEY_BYTES}.`
    );
  }

  /* Reject an all-zero key. It is a valid AES key mathematically, but in
   * practice it means a placeholder was left in configuration or a buffer was never
   * filled - and it would be the first key any attacker tries. */
  if (key.every((byte) => byte === 0)) {
    throw new Error('ENCRYPTION_KEY is all zero bytes. Generate a real one: npm run keygen');
  }

  return key;
}

/**
 * Derive a labelled sub-key from the master key using HKDF-SHA256.
 *
 * HKDF (RFC 5869) is the standard way to turn one key into several. The `info`
 * parameter is a label: change the label and you get a completely different,
 * unrelated key. That is exactly the property we want for key separation.
 *
 * The salt is a fixed application string rather than random. That is correct
 * here: HKDF's salt adds entropy when the input key material is weak (a
 * password, say). Our master key is already 256 bits of output from a CSPRNG, so
 * there is no weakness to compensate for - and a fixed salt means the derivation
 * is reproducible, which it must be, or we could not decrypt yesterday's data.
 */
function deriveSubKey(masterKey, label) {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      masterKey,
      Buffer.from('cv-collector:hkdf:v1', 'utf8'), // salt (fixed - see above)
      Buffer.from(label, 'utf8'), // info (the purpose label)
      KEY_BYTES
    )
  );
}

/**
 * Build the key set the rest of this module uses.
 * Called once at startup from config.js.
 */
function createKeyRing(rawMasterKey) {
  const master = parseMasterKey(rawMasterKey);

  const keys = {
    /** Encrypts field values and file bytes. THIS is the key MySQL needs. */
    encryption: deriveSubKey(master, 'field-encryption/aes-256-cbc'),
    /** HMACs searchable values into a deterministic blind index. */
    blindIndex: deriveSubKey(master, 'blind-index/hmac-sha256'),
    /** HMACs rows and files so tampering is detectable. */
    mac: deriveSubKey(master, 'integrity/hmac-sha256'),
    /** Keyed fingerprint of file contents, for duplicate detection. */
    fingerprint: deriveSubKey(master, 'content-fingerprint/hmac-sha256'),

    /**
     * Signs login session cookies.
     *
     * Its own sub-key, not the field-encryption key, for the same
     * key-separation reason as everything else: a session cookie is handed to a
     * browser, so its signing key is exposed to more of the system than the key
     * that protects data at rest. Compromising one must not compromise the other.
     */
    session: deriveSubKey(master, 'session-cookie/hmac-sha256'),

    /**
     * Hashes the email addresses allowed to log in.
     *
     * WHY THIS EXISTS. The requirement was that the authorised email must not be
     * readable anywhere in the code or config. So instead of storing
     * "someone@example.com", we store HMAC-SHA256 of it and compare hashes at
     * login time.
     *
     * WHY HMAC AND NOT A PLAIN SHA-256? Because a company email address is
     * guessable. Someone who finds `sha256("...")` in configuration could generate hashes
     * for every plausible name at that domain - firstname.lastname@company.com and
     * a few hundred variants - and match in seconds. That is a dictionary attack,
     * and a plain hash gives no protection against it.
     *
     * HMAC mixes in a secret key, so without ENCRYPTION_KEY an attacker cannot
     * compute even one candidate hash. The stored value becomes genuinely opaque
     * rather than merely encoded.
     *
     * WHAT THIS DOES NOT DO, stated plainly: it does not stop someone who can
     * control the deployment from adding their own hash. Nothing can - whoever controls the
     * deployment controls the application. What it does is make the existing
     * authorised address unreadable, and make every attempt visible in the log.
     */
    allowlist: deriveSubKey(master, 'login-allowlist/hmac-sha256'),

    /**
     * Hashes the six-digit login codes.
     *
     * The plaintext code is NEVER stored - only an HMAC of it. Same reasoning as
     * a password: if someone dumps the process memory, reads a swap file, or the
     * pending-code store is ever moved to a database, they get hashes rather than
     * a set of currently-valid login codes.
     *
     * A six-digit code has only a million possibilities, so a plain hash would be
     * brute-forced instantly - a laptop tries all 1,000,000 in well under a
     * second. Keying it means an attacker cannot test even one candidate without
     * ENCRYPTION_KEY, which is what makes hashing the code worth doing at all.
     */
    otp: deriveSubKey(master, 'login-code/hmac-sha256'),

    /**
     * Indexes actors in the audit log.
     *
     * This MUST NOT reuse blindIndex. Reusing it would make
     * audit_log.actor_blind_index directly comparable with
     * candidates.email_blind_index. A database reader could then submit a guessed
     * address to the login form, observe the audit index, and identify the
     * candidate row carrying the same value.
     */
    auditActorIndex: deriveSubKey(master, 'audit-actor-index/hmac-sha256'),

    /**
     * Links audit log entries into a tamper-evident chain.
     *
     * THIS IS THE MOST IMPORTANT SUB-KEY IN THE FILE, because it is the only
     * thing in the entire design that constrains a database ADMINISTRATOR.
     *
     * Encryption stops an admin READING the data. Nothing stops an admin
     * DELETING it - DELETE and TRUNCATE never look at row contents, so there is
     * no point in that operation where a key could be demanded. That is a
     * property of how databases work, not a gap in this implementation.
     *
     * What a keyed chain does instead is make deletion and alteration
     * IMPOSSIBLE TO HIDE. Each entry's hash covers the previous entry's hash, so
     * the log is a linked list sealed end to end. Remove entry 5, or change one
     * byte of it, and every hash from 6 onwards no longer matches.
     *
     * WHY THIS KEY EXISTS RATHER THAN A PLAIN SHA-256 CHAIN. With an unkeyed
     * hash, an admin who deleted entries 5 to 10 could simply RECOMPUTE the
     * chain from entry 11 onward - the arithmetic is public, so the repaired log
     * would verify perfectly and the deletion would be invisible. Keying the
     * chain with HMAC means recomputation requires this key. An admin holding
     * every database privilege but not the key can destroy the log, but cannot
     * produce a log that passes verification. Destruction is loud; forgery is
     * what had to be prevented.
     *
     * It follows that the audit log is the integrity backstop for the WHOLE
     * database, not just for itself: every submission writes an entry, so
     * deleting a candidate row leaves its audit entry behind, and deleting that
     * entry breaks the chain.
     */
    auditChain: deriveSubKey(master, 'audit-chain/hmac-sha256'),

    /**
     * Encrypts backup archives.
     *
     * Separate from the field-encryption key on purpose - see the note about
     * MySQL at the top of this file. The short version: the encryption sub-key
     * gets handed out for DB-level decryption, and a backup archive should not
     * be openable by everyone who was ever given that.
     */
    backup: deriveSubKey(master, 'backup-archive/aes-256-cbc'),

    /** Authenticates backup bytes independently of every other MAC in the app. */
    backupMac: deriveSubKey(master, 'backup-archive/hmac-sha256'),
  };

  /* Overwrite the master key in memory now that the sub-keys exist. It is not
   * needed again, and the shorter a secret lives in RAM the smaller the window
   * in which a crash dump or a memory-scraping process could capture it.
   *
   * Be clear-eyed about how much this achieves: JavaScript strings are
   * immutable and garbage-collected, so the original configuration string may still
   * linger elsewhere. This is a cheap, partial measure, not a guarantee. */
  master.fill(0);

  return Object.freeze(keys);
}

/* ===========================================================================
 * FIELD ENCRYPTION
 * ======================================================================== */

/**
 * Encrypt one text value.
 *
 * @returns {{ct: Buffer, iv: Buffer}} ciphertext and the IV used
 *
 * A FRESH RANDOM IV FOR EVERY VALUE. This is not optional and it is the single
 * most important detail in this function.
 *
 * With CBC, the IV is XORed into the first plaintext block. Encrypting the same
 * value twice with the same key AND the same IV produces byte-identical
 * ciphertext. An attacker reading the database could then see that rows 4 and 91
 * hold the same email address, that these thirty rows all share a surname, and
 * so on - without decrypting anything. That is exactly the pattern leakage that
 * makes ECB mode notorious.
 *
 * A random IV per value means the same plaintext encrypts to something different
 * every single time. The IV is not a secret; it is stored in plain sight next to
 * the ciphertext. It only has to be UNPREDICTABLE and never reused with the same
 * key, which randomBytes gives us.
 */
function encryptField(keys, plaintext) {
  const value = plaintext === null || plaintext === undefined ? '' : String(plaintext);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(CIPHER_ALGORITHM, keys.encryption, iv);
  // Node applies PKCS#7 padding automatically, which is what MySQL expects too.
  const ct = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return { ct, iv };
}

/**
 * Decrypt one field back to text.
 *
 * Returns null rather than throwing when the input is missing, so a partially
 * populated row does not crash a whole admin page. A genuine decryption failure
 * (wrong key, corrupted data) DOES throw - that is a real problem and must be
 * loud.
 */
function decryptField(keys, ct, iv) {
  if (!ct || !iv) return null;
  const ctBuf = Buffer.isBuffer(ct) ? ct : Buffer.from(ct);
  const ivBuf = Buffer.isBuffer(iv) ? iv : Buffer.from(iv);

  if (ctBuf.length === 0) return '';

  if (ivBuf.length !== IV_BYTES) {
    throw new Error(`Stored IV is ${ivBuf.length} bytes, expected ${IV_BYTES}. Data is corrupt.`);
  }

  try {
    const decipher = crypto.createDecipheriv(CIPHER_ALGORITHM, keys.encryption, ivBuf);
    return Buffer.concat([decipher.update(ctBuf), decipher.final()]).toString('utf8');
  } catch (err) {
    /* The overwhelmingly likely cause is the wrong key - someone changed
     * ENCRYPTION_KEY while encrypted data already existed. OpenSSL's
     * own message ("bad decrypt") does not hint at that at all, so we say it. */
    throw new Error(
      'Decryption failed. The ENCRYPTION_KEY in the app vault does not match the key ' +
        'this data was encrypted with, or the row has been corrupted. ' +
        `(underlying error: ${err.message})`
    );
  }
}

/* ===========================================================================
 * BLIND INDEX - keeping an encrypted column searchable
 * ======================================================================== */

/**
 * Produce a deterministic, keyed fingerprint of a value so it can be indexed,
 * searched for exactly, and constrained to be UNIQUE - while the value itself
 * stays encrypted.
 *
 * THE PROBLEM THIS SOLVES, because it is not obvious:
 *
 *   Encrypting `email` with a random IV means the same address produces
 *   different ciphertext every time. Two things break immediately:
 *
 *     1. `UNIQUE (email_ct)` no longer prevents duplicates - two rows for the
 *        same person have different ciphertext, so the index sees them as
 *        different values.
 *     2. `WHERE email_ct = ?` can never match, because you cannot reproduce the
 *        ciphertext without knowing which random IV was used.
 *
 *   So the moment you encrypt a column, you lose the ability to look it up. That
 *   catches out almost everyone doing this for the first time.
 *
 * THE FIX: store a second column containing HMAC-SHA256(key, normalised value).
 *
 *   Deterministic, so the same email always gives the same 64 hex characters:
 *     -> UNIQUE works.
 *     -> WHERE email_blind_index = ? works, and uses an index, so it is instant.
 *
 * WHY HMAC AND NOT A PLAIN SHA-256 HASH? Because the set of real email addresses
 * is small enough to enumerate. An attacker with a stolen database and a list of
 * a billion addresses can hash them all and match - the same reason unsalted
 * password hashes fail. HMAC mixes in a secret key, so without that key the
 * attacker cannot compute a single candidate hash. The index is "blind": useful
 * to us, meaningless to them.
 *
 * WHAT IT STILL LEAKS, honestly: equality. Anyone with the database can see that
 * two rows share the same email, even if they cannot tell what it is. That is
 * the unavoidable cost of making an encrypted column searchable, and it is the
 * accepted trade-off - the alternative is a column you can never query.
 *
 * ===========================================================================
 *  NORMALISATION LIVES HERE, ON PURPOSE
 * ===========================================================================
 * The blind index must be computed over EXACTLY the same bytes every single time,
 * or lookups silently miss - and "silently" is the dangerous word. A failed
 * lookup does not raise an error; it just returns no rows, so the application
 * concludes it has never seen this person and creates a duplicate.
 *
 * This function therefore does the full normalisation ITSELF rather than trusting
 * callers to have done it. That was a real bug, caught by the test suite:
 *
 *   * The WRITE path passed an email that validators.js had already cleaned
 *     (trimmed, lower-cased, invisible characters stripped).
 *   * The READ path - the admin search - passed `req.query.q` almost raw.
 *
 * So the same address could produce two different indexes depending on which
 * code path computed it. A search containing a stray zero-width character would
 * quietly match nothing.
 *
 * The lesson generalises: when a function's correctness depends on its input
 * being in a canonical form, canonicalise inside the function. Do not document a
 * precondition and hope every caller honours it - one eventually will not.
 *
 * SAFE TO CHANGE RETROSPECTIVELY: stripping invisible characters from an already
 * clean string is a no-op, so every previously stored index still matches. No
 * migration is needed. Had that not been true, changing this function would have
 * required recomputing every blind index in the table.
 */
function normalizeEmail(value) {
  return String(value === null || value === undefined ? '' : value)
    /* C0/C1 controls and DEL are never meaningful in an email address. Use
     * escaped code points here rather than embedding invisible bytes in source. */
    .replace(/[\u0000-\u001f\u007f-\u009f]/gu, '')
    // Strip only the explicitly invisible Unicode formatting characters.
    .replace(/[\u200b-\u200d\ufeff]/gu, '')
    .trim()
    .toLowerCase();
}

function keyedEmailIndex(key, value) {
  return crypto.createHmac('sha256', key).update(normalizeEmail(value), 'utf8').digest('hex');
}

function blindIndex(keys, value) {
  return keyedEmailIndex(keys.blindIndex, value);
}

/** Audit actors use a separate namespace so their indexes cannot identify rows
 * in candidates merely by equality. */
function auditActorBlindIndex(keys, value) {
  return keyedEmailIndex(keys.auditActorIndex, value);
}

/* ===========================================================================
 * INTEGRITY - detecting tampering
 * ======================================================================== */

/**
 * Compute the MAC that protects one candidate row.
 *
 * WHAT THIS DEFENDS AGAINST. Encryption gives you confidentiality - an attacker
 * cannot READ the data. It does not give you integrity - with CBC, an attacker
 * with write access to the database can flip bits in the ciphertext and change
 * what it decrypts to. They cannot choose the result precisely, but they can
 * corrupt records silently, and in some constructions do worse.
 *
 * An HMAC over the stored bytes makes that detectable: change any byte and the
 * MAC no longer matches.
 *
 * WHY THE BLIND INDEX IS INCLUDED IN THE MAC. Without it, an attacker could copy
 * the encrypted name columns from row A over row B. Every individual value would
 * still decrypt correctly and every MAC over just those values would still
 * verify - you would simply have the wrong name attached to the wrong email.
 * Binding the MAC to the blind index (which identifies the person) means the
 * fields are cryptographically tied to the row they belong to.
 *
 * "ENCRYPT-THEN-MAC": we MAC the CIPHERTEXT, not the plaintext. That ordering
 * matters. It lets us verify before attempting decryption, so malformed data is
 * rejected without ever being fed to the cipher - which is what closes padding
 * oracle attacks, a real and practical break against CBC.
 *
 * Length prefixes (the `:${buf.length}:` parts) stop a "canonicalisation"
 * attack: without them, the concatenation of ("ab","c") and ("a","bc") would be
 * identical, so one row's MAC could be replayed onto a different row whose
 * fields split differently.
 */
function computeRowMac(keys, parts) {
  const hmac = crypto.createHmac('sha256', keys.mac);
  hmac.update(`v${FORMAT_VERSION}`);
  for (const part of parts) {
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(String(part), 'utf8');
    hmac.update(`:${buf.length}:`); // length prefix - see above
    hmac.update(buf);
  }
  return hmac.digest('hex');
}

/**
 * Verify a MAC in constant time.
 *
 * `expected === actual` on a hex string leaks, through timing, how many leading
 * characters matched - which is enough to forge a MAC one character at a time
 * over enough requests. timingSafeEqual always compares every byte.
 *
 * It throws when the lengths differ, so we check that first and return false
 * instead of letting an exception escape.
 */
function macMatches(expectedHex, actualHex) {
  if (
    typeof expectedHex !== 'string' ||
    typeof actualHex !== 'string' ||
    !/^[0-9a-fA-F]{64}$/.test(expectedHex) ||
    !/^[0-9a-fA-F]{64}$/.test(actualHex)
  ) {
    return false;
  }
  try {
    return crypto.timingSafeEqual(
      Buffer.from(expectedHex, 'hex'),
      Buffer.from(actualHex, 'hex')
    );
  } catch {
    /* Defensive last line: malformed values are untrusted database input.
     * Integrity checks must report false, never turn corruption into a crash. */
    return false;
  }
}

/* ===========================================================================
 * CONTENT FINGERPRINT - duplicate detection without a reversible hash
 * ======================================================================== */

/**
 * A keyed fingerprint of a file's plaintext bytes, used to notice that the same
 * CV has been uploaded again.
 *
 * WHY HMAC RATHER THAN A BARE SHA-256? A plain SHA-256 of the file is a
 * fingerprint anyone can compute. Someone holding a stolen database and a copy
 * of a particular document could hash it and prove that a specific person
 * submitted that specific file - a real confidentiality leak, even though the
 * hash cannot be reversed into the document.
 *
 * With HMAC the fingerprint is only computable with our key, so it is useful to
 * us for deduplication and worthless to anyone else. Deduplication still works
 * exactly as before, because HMAC is deterministic.
 */
function contentFingerprint(keys, buffer) {
  return crypto.createHmac('sha256', keys.fingerprint).update(buffer).digest('hex');
}

/* ===========================================================================
 * FILE ENCRYPTION
 * ======================================================================== */

/**
 * Wrap a file's bytes into a self-contained encrypted blob.
 *
 *   [ 6 bytes magic "CVENC\x01" ][ 16 bytes IV ][ ciphertext ][ 32 bytes HMAC ]
 *
 * SELF-CONTAINED IS A DELIBERATE CHOICE. We could store the IV in the database
 * and keep only raw ciphertext on disk. We do not, because then losing the
 * database would make every file permanently undecryptable even though you still
 * had the key. As written, the uploads folder plus ENCRYPTION_KEY is enough to
 * recover everything - a much better failure mode, and it costs 54 bytes.
 *
 * The HMAC covers the magic, the IV and the ciphertext, so truncation, bit
 * flips and IV substitution are all detected.
 */
function encryptFile(keys, plaintextBuffer) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(CIPHER_ALGORITHM, keys.encryption, iv);
  const ct = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);

  const body = Buffer.concat([FILE_MAGIC, iv, ct]);
  const mac = crypto.createHmac('sha256', keys.mac).update(body).digest();

  return {
    blob: Buffer.concat([body, mac]),
    iv,
    macHex: mac.toString('hex'),
  };
}

/**
 * Unwrap and verify an encrypted file blob.
 *
 * The order here is the important part: check the magic, check the length,
 * VERIFY THE MAC, and only then decrypt. Decrypting first and validating
 * afterwards is what creates a padding oracle.
 */
function decryptFile(keys, blob) {
  const buf = Buffer.isBuffer(blob) ? blob : Buffer.from(blob);

  const minimumLength = FILE_MAGIC.length + IV_BYTES + 16 + 32; // + one AES block
  if (buf.length < minimumLength) {
    throw new Error(
      `Encrypted file is only ${buf.length} bytes; the format needs at least ${minimumLength}. ` +
        `It is truncated.`
    );
  }

  if (buf.subarray(0, FILE_MAGIC.length).compare(FILE_MAGIC) !== 0) {
    throw new Error(
      'This file is not in the expected encrypted format (magic bytes missing). ' +
        'It may be a plaintext file from before encryption was enabled - see ' +
        'scripts/migrate-encrypt.js'
    );
  }

  const macStart = buf.length - 32;
  const body = buf.subarray(0, macStart);
  const storedMac = buf.subarray(macStart);

  const expectedMac = crypto.createHmac('sha256', keys.mac).update(body).digest();

  // Constant-time. Both are 32 bytes by construction, so timingSafeEqual is safe
  // to call directly here.
  if (!crypto.timingSafeEqual(expectedMac, storedMac)) {
    throw new Error(
      'File integrity check FAILED. The encrypted file has been modified, or the ' +
        'ENCRYPTION_KEY does not match. Refusing to decrypt it.'
    );
  }

  const iv = body.subarray(FILE_MAGIC.length, FILE_MAGIC.length + IV_BYTES);
  const ct = body.subarray(FILE_MAGIC.length + IV_BYTES);

  const decipher = crypto.createDecipheriv(CIPHER_ALGORITHM, keys.encryption, iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/** Is this buffer one of our encrypted files? Used by the migration script. */
function looksEncrypted(buffer) {
  return (
    Buffer.isBuffer(buffer) &&
    buffer.length >= FILE_MAGIC.length &&
    buffer.subarray(0, FILE_MAGIC.length).compare(FILE_MAGIC) === 0
  );
}

/* ===========================================================================
 * AUDIT CHAIN - making deletion and alteration impossible to HIDE
 *
 * The audit log is a hash chain. Entry n's hash covers entry n-1's hash, so the
 * whole log is sealed end to end:
 *
 *   entry_hash[0] = HMAC(k, GENESIS || fields[0])
 *   entry_hash[n] = HMAC(k, entry_hash[n-1] || fields[n])
 *
 * Change one byte of entry 5, or delete it outright, and entry 6's stored hash
 * stops matching what entry 6 recomputes to. Verification walks the chain and
 * reports the first entry where that happens.
 *
 * See the auditChain note in createKeyRing() for why this is HMAC rather than a
 * bare SHA-256 - it is the difference between "an admin cannot hide a deletion"
 * and "an admin repairs the chain in one line of SQL".
 *
 * THE ONE ATTACK A CHAIN DOES NOT CATCH BY ITSELF: truncating the TAIL. Deleting
 * the last N entries leaves a chain that is internally perfect - it is simply
 * shorter, and nothing inside the log says how long it should be. That is why
 * appendEntry() also writes a SIGNED HEAD RECORD outside the database
 * (logs/audit-head.json). The head record is MACed with this same key, so an
 * admin without the key cannot forge a shorter one to match. See signAuditHead().
 * ======================================================================== */

/**
 * The chain's starting value: 64 zeros. The first entry has no predecessor, and
 * an explicit genesis constant is better than a NULL because it keeps the hash
 * computation identical for every entry, including the first.
 */
const AUDIT_GENESIS_HASH = '0'.repeat(MAC_HEX_LENGTH);

/**
 * Compute one audit entry's chain hash.
 *
 * @param {object} keys
 * @param {string} prevHash  entry_hash of the previous entry, or AUDIT_GENESIS_HASH
 * @param {Array<Buffer|string|null>} parts  this entry's fields, in a FIXED order
 *
 * NULL IS ENCODED DISTINCTLY FROM AN EMPTY VALUE, and that is not fussiness. If
 * both hashed to the same bytes, an admin could change a NULL ip_ct to an empty
 * string (or the reverse) and the chain would still verify - a silent edit, which
 * is precisely what this construction exists to prevent. The `:n:` marker and the
 * `:b<len>:` prefix keep the two cases separate, and the length prefix stops the
 * canonicalisation attack described in computeRowMac().
 */
function auditEntryHash(keys, prevHash, parts) {
  const hmac = crypto.createHmac('sha256', keys.auditChain);
  hmac.update(`v${FORMAT_VERSION}:audit-chain:`);

  /* The previous hash is length-prefixed exactly like a field, so that it cannot
   * be confused with the first field of the entry. */
  const prev = Buffer.from(String(prevHash === null || prevHash === undefined ? '' : prevHash), 'utf8');
  hmac.update(`:b${prev.length}:`);
  hmac.update(prev);

  for (const part of parts) {
    if (part === null || part === undefined) {
      hmac.update(':n:'); // NULL - deliberately not the same as an empty value
      continue;
    }
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(String(part), 'utf8');
    hmac.update(`:b${buf.length}:`);
    hmac.update(buf);
  }

  return hmac.digest('hex');
}

/**
 * MAC the chain head, so the "how long should this log be?" record cannot be
 * forged by someone who can write the file but does not have the key.
 *
 * Without this, tail truncation would be trivially concealable: delete the last
 * fifty entries, then edit logs/audit-head.json to claim the log is fifty entries
 * shorter. With it, that edit produces a head record whose MAC does not verify,
 * and `npm run audit:verify` says so.
 *
 * Being honest about the limit: an attacker holding the KEY can forge both the
 * chain and the head, and this whole construction falls. It defends against the
 * adversary the requirement actually named - a database administrator, with every
 * privilege MySQL can grant and no access to ENCRYPTION_KEY.
 */
function signAuditHead(keys, seq, entryHash) {
  return crypto
    .createHmac('sha256', keys.auditChain)
    .update(`v${FORMAT_VERSION}:audit-head:`)
    .update(`:${String(seq).length}:`)
    .update(String(seq))
    .update(`:${String(entryHash).length}:`)
    .update(String(entryHash))
    .digest('hex');
}

/* ===========================================================================
 * BACKUP ARCHIVES
 *
 * Same construction as encryptFile(), with two differences:
 *
 *   * its own magic bytes, so a backup cannot be mistaken for a CV; and
 *   * its own KEY - see the note at the top of this file. The field-encryption
 *     key is deliberately handed out for MySQL-side decryption, and a backup
 *     archive must not be openable by everyone who has ever been given that.
 *
 * NOTE ON SIZE: this works on whole buffers, so the archive is held in memory
 * while it is sealed. Fine at this project's scale (kilobytes to a few megabytes)
 * and it keeps the format identical to the file path, which is worth more here
 * than streaming. If your dumps ever reach hundreds of megabytes, convert this to
 * a stream with crypto.createCipheriv piped through - the format does not change.
 * ======================================================================== */

/**
 * Backup v1 used the application's general integrity key for its HMAC. Version 2
 * derives a backup-only MAC key. Keep v1 decrypt-only support so archives made
 * before this separation remain recoverable; all new archives are v2.
 */
const BACKUP_MAGIC_V1 = Buffer.from('CVBAK\x01', 'ascii'); // legacy, decrypt only
const BACKUP_MAGIC = Buffer.from('CVBAK\x02', 'ascii'); // current version

/**
 * Seal a backup archive.
 *
 *   [ 6 bytes magic "CVBAK\x02" ][ 16 bytes IV ][ ciphertext ][ 32 bytes HMAC ]
 *
 * Encrypt-then-MAC, same as everywhere else: the HMAC covers the magic and the
 * IV as well as the ciphertext, so truncation and IV substitution are detected
 * before a single byte is decrypted.
 */
function encryptBackup(keys, plaintextBuffer) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(CIPHER_ALGORITHM, keys.backup, iv);
  const ct = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);

  const body = Buffer.concat([BACKUP_MAGIC, iv, ct]);
  const mac = crypto.createHmac('sha256', keys.backupMac).update(body).digest();

  return Buffer.concat([body, mac]);
}

/** Open a sealed backup archive. Verifies before decrypting. */
function decryptBackup(keys, blob) {
  const buf = Buffer.isBuffer(blob) ? blob : Buffer.from(blob);

  const minimumLength = BACKUP_MAGIC.length + IV_BYTES + 16 + 32;
  if (buf.length < minimumLength) {
    throw new Error(
      `Backup archive is only ${buf.length} bytes; the format needs at least ` +
        `${minimumLength}. It is truncated or was never a backup.`
    );
  }

  const magic = buf.subarray(0, BACKUP_MAGIC.length);
  const isV2 = magic.compare(BACKUP_MAGIC) === 0;
  const isV1 = magic.compare(BACKUP_MAGIC_V1) === 0;

  if (!isV2 && !isV1) {
    throw new Error(
      'This file is not an encrypted backup archive (magic bytes missing). ' +
        'A plain .sql or .zip from before backups were encrypted will look like this.'
    );
  }

  const macStart = buf.length - 32;
  const body = buf.subarray(0, macStart);
  const storedMac = buf.subarray(macStart);
  const expectedMac = crypto
    .createHmac('sha256', isV2 ? keys.backupMac : keys.mac)
    .update(body)
    .digest();

  if (!crypto.timingSafeEqual(expectedMac, storedMac)) {
    throw new Error(
      'Backup integrity check FAILED. The archive has been modified, or the ' +
        'ENCRYPTION_KEY does not match the one it was sealed with. Refusing to restore it.'
    );
  }

  const iv = body.subarray(BACKUP_MAGIC.length, BACKUP_MAGIC.length + IV_BYTES);
  const ct = body.subarray(BACKUP_MAGIC.length + IV_BYTES);

  const decipher = crypto.createDecipheriv(CIPHER_ALGORITHM, keys.backup, iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/* ===========================================================================
 * LOGIN ALLOWLIST
 * ======================================================================== */

/**
 * Turn an email address into the opaque token stored in AUTHORIZED_USERS.
 *
 * Normalisation matters as much as it does for the blind index: the same address
 * must always produce the same hash, or a legitimate user is locked out with no
 * explanation - and with nothing in the log to suggest why, since the hash simply
 * fails to match. A person typing their address into the login form or the
 * authorise script may add whitespace or capitals, so we clean it here rather
 * than trusting the caller to have done it.
 */
function allowlistHash(keys, email) {
  return keyedEmailIndex(keys.allowlist, email);
}

/**
 * Is this email on the allowlist?
 *
 * Compares in CONSTANT TIME against every entry, and deliberately does not stop
 * at the first match.
 *
 * Why bother, when the attacker supplies the email and already knows it? Because
 * the timing would leak information about the LIST: a short-circuiting loop
 * returns faster for an address whose hash sorts early, which over many attempts
 * reveals how many entries there are and roughly where a near-miss fell. Small
 * leak, free to close.
 */
function isAllowlisted(keys, email, allowedHashes) {
  const candidate = allowlistHash(keys, email);
  let matched = false;
  for (const entry of allowedHashes) {
    // Bitwise OR, not `||`, so every entry is always compared.
    matched = macMatches(entry, candidate) | matched;
  }
  return Boolean(matched);
}

/* ===========================================================================
 * SESSION TOKENS
 *
 * A signed, stateless token stored in an httpOnly cookie.
 *
 * WHY STATELESS RATHER THAN A SERVER-SIDE SESSION STORE?
 *   An in-memory store would be simpler to revoke, but it also means every
 *   restart logs everyone out, and it cannot be shared if you ever run two
 *   processes. A signed token needs no storage at all.
 *
 *   The trade-off is honest: you cannot revoke ONE token before it expires. Two
 *   things mitigate that - a short lifetime (hours, not weeks), and the epoch
 *   below, which invalidates every token at once.
 *
 * FORMAT:  base64url(payload_json) "." base64url(hmac_sha256)
 *
 *   This is deliberately NOT a JWT. JWT's `alg` header field has caused a long
 *   list of real vulnerabilities - libraries that accepted `alg: none`, or let an
 *   attacker switch RS256 to HS256 and sign with the public key. Our format has
 *   no algorithm field to confuse: there is exactly one algorithm, it is not
 *   negotiable, and it is not read from attacker-controlled input.
 * ======================================================================== */

/** base64url - the URL-safe alphabet, no padding. Safe inside a cookie value. */
function b64u(buffer) {
  return Buffer.from(buffer).toString('base64url');
}

/**
 * Create a session token.
 *
 * @param {object} claims  Anything JSON-serialisable. Keep it small - it travels
 *                         on every request.
 * @param {number} ttlSeconds
 * @param {number} epoch   Bumping this in the app vault invalidates every existing token.
 */
function signSession(keys, claims, ttlSeconds, epoch = 1) {
  const nowSeconds = Math.floor(Date.now() / 1000);

  /* THE ABSOLUTE DEADLINE, AND WHY exp IS CLAMPED TO IT.
   *
   * An idle timeout is implemented by re-signing this token on every
   * authenticated request with a fresh, short `exp`. Done naively that is an
   * unbounded extension: a session that is used often enough never expires, and
   * SESSION_TTL_HOURS quietly stops meaning anything.
   *
   * So a caller may pass `hardExp` - an absolute unix time set ONCE at login and
   * carried forward unchanged through every re-issue. `exp` is then the earlier of
   * "now + the idle window" and that deadline. The clamp lives here, in the one
   * function that mints tokens, rather than in each caller - a sliding window whose
   * bound is enforced at the call sites is a sliding window that will eventually
   * escape at a new call site. */
  const requestedExp = nowSeconds + ttlSeconds;
  const hardExp = typeof claims.hardExp === 'number' ? claims.hardExp : null;
  const exp = hardExp === null ? requestedExp : Math.min(requestedExp, hardExp);

  const payload = {
    ...claims,
    iat: nowSeconds,
    exp,
    epoch,
    /* A random id so two tokens issued in the same second still differ, which
     * makes them individually identifiable in the log.
     *
     * PRESERVED across a re-issue when the caller supplies one. Without this, every
     * sliding-window refresh would mint a new jti and `npm run audit:show
     * --sessions` could no longer group what one login went on to do - the audit
     * trail would show one session per request. The value only ever comes from a
     * token whose MAC has already been verified, so it is not attacker-chosen. */
    jti:
      typeof claims.jti === 'string' && /^[0-9a-f]{16}$/.test(claims.jti)
        ? claims.jti
        : crypto.randomBytes(8).toString('hex'),
  };

  const body = b64u(JSON.stringify(payload));
  const mac = crypto.createHmac('sha256', keys.session).update(body).digest();
  return `${body}.${b64u(mac)}`;
}

/**
 * Verify a session token and return its claims, or null.
 *
 * ORDER MATTERS: signature FIRST, then parse, then check expiry.
 *
 * Parsing attacker-controlled JSON before verifying the signature means running
 * a parser on untrusted input for no reason. Verify first and a forged token is
 * discarded before anything looks at its contents.
 */
function verifySession(keys, token, expectedEpoch = 1) {
  if (typeof token !== 'string' || token.length === 0 || token.length > 4096) return null;

  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [body, providedMac] = parts;

  const expectedMac = b64u(
    crypto.createHmac('sha256', keys.session).update(body).digest()
  );

  // Constant-time. Length check first, because timingSafeEqual throws on a
  // mismatch and a length difference would otherwise leak through the exception.
  if (providedMac.length !== expectedMac.length) return null;
  if (
    !crypto.timingSafeEqual(Buffer.from(providedMac), Buffer.from(expectedMac))
  ) {
    return null;
  }

  let claims;
  try {
    claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp <= nowSeconds) return null;
  // A token issued in the future means a clock problem or a forgery attempt.
  if (typeof claims.iat !== 'number' || claims.iat > nowSeconds + 60) return null;
  if (claims.epoch !== expectedEpoch) return null;

  /* The absolute deadline is checked here as well as being clamped at signing time.
   *
   * Belt and braces on purpose: the clamp in signSession() is what keeps a sliding
   * session bounded, but it only protects tokens THIS build minted. A token signed
   * by an earlier build - or by a future one with a bug in the clamp - would carry a
   * hardExp that nothing enforced. Checking it on the way in costs one comparison
   * and makes the deadline true of every token that is accepted, not merely of every
   * token that is issued.
   *
   * A malformed hardExp is a rejection rather than an ignore. "Present but not a
   * number" is either corruption or an attempt to disable the cap by making it
   * unreadable, and neither deserves the benefit of the doubt. */
  if ('hardExp' in claims) {
    if (typeof claims.hardExp !== 'number' || claims.hardExp <= nowSeconds) return null;
  }

  return claims;
}

/** Random, URL-safe value - used for the login challenge id. */
function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

/* ===========================================================================
 * HELPERS
 * ======================================================================== */

/** Generate a fresh 256-bit master key. Used by scripts/keygen.js. */
function generateMasterKey() {
  /* randomBytes, never Math.random. Math.random is a fast PRNG designed for
   * simulations - it is seeded predictably and its output can be reconstructed
   * from a few samples. randomBytes draws from the operating system's
   * cryptographic entropy pool. Using Math.random for a key is a total break. */
  return crypto.randomBytes(KEY_BYTES);
}

/**
 * The AES key MySQL needs, as uppercase hex for UNHEX().
 *
 * This is the derived ENCRYPTION sub-key, not the master key from the vault. Handing
 * out the sub-key rather than the master is deliberate: it is the least
 * authority that gets the job done. Someone with this can decrypt field values,
 * but cannot compute blind indexes or forge MACs.
 */
function encryptionKeyHex(keys) {
  return keys.encryption.toString('hex').toUpperCase();
}

module.exports = {
  createKeyRing,
  parseMasterKey,
  generateMasterKey,
  encryptionKeyHex,

  encryptField,
  decryptField,
  normalizeEmail,
  blindIndex,
  auditActorBlindIndex,

  computeRowMac,
  macMatches,
  contentFingerprint,

  allowlistHash,
  isAllowlisted,
  signSession,
  verifySession,
  randomToken,

  encryptFile,
  decryptFile,
  looksEncrypted,

  auditEntryHash,
  signAuditHead,
  AUDIT_GENESIS_HASH,

  encryptBackup,
  decryptBackup,

  CIPHER_ALGORITHM,
  KEY_BYTES,
  IV_BYTES,
  FORMAT_VERSION,
  FILE_MAGIC,
  BACKUP_MAGIC,
  BACKUP_MAGIC_V1,
};
