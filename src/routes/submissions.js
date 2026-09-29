/**
 * routes/submissions.js
 * ---------------------------------------------------------------------------
 * POST /api/submissions   - the public endpoint the CV form posts to.
 *
 * THE ORDER OF OPERATIONS HERE IS DELIBERATE. Read this before editing:
 *
 *   1. Parse the multipart request, keeping the file IN MEMORY.
 *   2. Validate the text fields.            <- cheap, do it first
 *   3. Validate the file's real bytes.      <- still cheap, nothing saved yet
 *   4. ENCRYPT everything, and compute the blind index + fingerprint.
 *   5. BEGIN TRANSACTION
 *        5a. Insert-or-update the candidate, keyed on the BLIND INDEX.
 *        5b. Work out whether they have submitted before.
 *        5c. Bail out early if this exact file was already received.
 *        5d. Insert the resume row.
 *        5e. Encrypt the file and write it to disk, with fsync.
 *      COMMIT
 *   6. On a PRE-COMMIT failure: roll back and delete the unreferenced file.
 *      On a POST-COMMIT checkpoint failure: return an error, but preserve the
 *      now-referenced encrypted file and mark the error dataCommitted.
 *
 * WHY MEMORY STORAGE INSTEAD OF multer's diskStorage?
 *   diskStorage writes the file to disk BEFORE any of our code runs. Two problems,
 *   and encryption makes the second one much worse:
 *
 *     * A rejected file (a .exe, a 6MB PNG, a fake PDF) has already touched the
 *       filesystem, and we must remember to delete it on every failure path.
 *     * It would land there in PLAINTEXT. Even if we encrypted it a moment later
 *       and deleted the original, the unencrypted bytes would remain recoverable
 *       from free space. Encryption at rest that briefly writes plaintext to rest
 *       is not encryption at rest.
 *
 *   Memory storage means the plaintext never reaches the disk at all.
 *   `limits.fileSize` still protects us: multer aborts the stream once the cap is
 *   exceeded, so a 2GB upload cannot exhaust RAM.
 *
 * WHY WRITE THE FILE INSIDE THE TRANSACTION, AT THE VERY END?
 *   The database row and the file must agree. Two orderings, both worse:
 *     - File first, then DB: if the DB fails you have an orphan file on disk that
 *       nothing references. Invisible junk.
 *     - COMMIT first, then file: if the write fails you have a row pointing at a
 *       file that does not exist. The admin page shows a CV that 404s.
 *   Writing last, and only committing once fsync succeeded, means the row becomes
 *   permanent only after the bytes are safely on the disk.
 */

'use strict';

const express = require('express');
const multer = require('multer');
const rateLimit = require('express-rate-limit');

const config = require('../config');
const { withTransaction, query } = require('../db');
const { validateSubmission } = require('../validators');
const { inspectResume, ALLOWED_EXTENSIONS } = require('../fileSignature');
const storage = require('../storage');
const cryptoModule = require('../crypto');
const audit = require('../audit');

const router = express.Router();
const keys = config.encryption.keys;

/* ===========================================================================
 * MAC HELPERS
 *
 * These define exactly which bytes each row's HMAC covers. They are also
 * duplicated in scripts/migrate-encrypt.js and scripts/rotate-key.js - if you
 * change one, change all three, or migrated rows will fail their integrity check.
 *
 * The first element is a domain-separation tag ('candidate' / 'resume'). Without
 * it, a MAC computed for one table could in principle be replayed onto the other
 * if their field layouts ever coincided. One constant string removes the whole
 * class of problem.
 *
 * The blind index / candidate_id is included so the MAC is bound to the ROW.
 * Otherwise an attacker with write access could copy one person's encrypted name
 * columns onto another person's record: every value would still decrypt fine and
 * a MAC over just those values would still verify. You would simply have the
 * wrong name against the wrong email, undetectably.
 * ======================================================================== */

function candidateRowMac(parts) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    parts.emailBlindIndex,
    parts.firstNameIv, parts.firstNameCt,
    parts.lastNameIv, parts.lastNameCt,
    parts.emailIv, parts.emailCt,
  ]);
}

function resumeRowMac(parts) {
  return cryptoModule.computeRowMac(keys, [
    'resume',
    String(parts.candidateId),
    parts.storedFilename,
    parts.filenameIv, parts.filenameCt,
    parts.contentFingerprint,
    parts.fileMac,
    String(parts.fileSizeBytes),
  ]);
}

/* ===========================================================================
 * multer setup - parses "multipart/form-data", the encoding a browser uses when
 * a form contains a file. Normal JSON body parsers cannot read it.
 * ======================================================================== */
const upload = multer({
  storage: multer.memoryStorage(),

  limits: {
    // THE most important limit. Without it, one person can post a 10GB file and
    // take the server down - a denial-of-service with no exploit required.
    fileSize: config.upload.maxBytes,
    files: 1, // exactly one file per request
    fields: 10,
    fieldNameSize: 100,
    fieldSize: 1024 * 10,
    parts: 15,
  },

  /**
   * A cheap pre-filter on the CLAIMED filename, before we buffer the bytes.
   *
   * This is an optimisation, NOT the security check - the real check is the
   * magic-byte inspection in fileSignature.js, which runs afterwards. The point
   * is to reject an obvious .exe immediately rather than spend time and memory
   * reading 5MB we are going to throw away.
   *
   * NEVER rely on fileFilter alone. `file.mimetype` at this stage is whatever the
   * client claimed it to be.
   */
  fileFilter(_req, file, cb) {
    const name = String(file.originalname || '').toLowerCase();
    const hasAllowedExtension = ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext));
    if (!hasAllowedExtension) {
      const err = new Error(`Only ${ALLOWED_EXTENSIONS.join(', ')} files are accepted.`);
      err.code = 'UNSUPPORTED_EXTENSION';
      return cb(err);
    }
    cb(null, true);
  },
});

/**
 * Rate limiting: bounded submissions per IP per window.
 *
 * Without it, a script can post thousands of CVs a minute and fill your database
 * and disk. Encryption does nothing to help here - encrypted junk is still junk,
 * and it costs CPU to produce.
 */
const submissionLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  limit: config.rateLimit.max,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    ok: false,
    error: 'Too many submissions from this network. Please try again later.',
  },
});

/**
 * multer's own errors (file too big, too many files, our fileFilter rejection)
 * arrive as middleware errors. We translate them into clean JSON with the right
 * HTTP status, otherwise Express would return an HTML stack trace.
 */
function handleUpload(req, res, next) {
  upload.single('resume')(req, res, (err) => {
    if (!err) return next();

    if (err instanceof multer.MulterError) {
      switch (err.code) {
        case 'LIMIT_FILE_SIZE':
          return res.status(413).json({
            ok: false,
            errors: {
              resume: `The file is larger than ${config.upload.maxMb} MB. Please upload a smaller CV.`,
            },
          });
        case 'LIMIT_FILE_COUNT':
        case 'LIMIT_UNEXPECTED_FILE':
          return res.status(400).json({
            ok: false,
            errors: { resume: 'Please attach exactly one file, in the "resume" field.' },
          });
        case 'LIMIT_FIELD_COUNT':
        case 'LIMIT_PART_COUNT':
        case 'LIMIT_FIELD_VALUE':
        case 'LIMIT_FIELD_KEY':
          return res.status(400).json({ ok: false, error: 'The submitted form was malformed.' });
        default:
          return res.status(400).json({ ok: false, error: `Upload failed: ${err.message}` });
      }
    }

    if (err.code === 'UNSUPPORTED_EXTENSION') {
      return res.status(415).json({ ok: false, errors: { resume: err.message } });
    }

    return next(err);
  });
}

/* ===========================================================================
 * THE ROUTE
 * ======================================================================== */
router.post('/', submissionLimiter, handleUpload, async (req, res, next) => {
  // Tracked outside the try block so the catch block can clean up a file that was
  // already written when a later step failed.
  let writtenFilename = null;
  /* Becomes true only after withTransaction() confirms COMMIT. A later external
   * checkpoint failure must surface to the caller, but it must never make cleanup
   * delete the now-durable upload. */
  let dataCommitted = false;

  try {
    /* --- STEP 1: validate the text fields --------------------------------
     *
     * Validation happens on the PLAINTEXT, before encryption. It has to: you
     * cannot check that ciphertext looks like an email address. This is the
     * general rule with encrypted storage - validate, normalise, then encrypt,
     * in that order, and never the other way round. */
    const validation = validateSubmission(req.body);
    if (!validation.ok) {
      return res.status(422).json({ ok: false, errors: validation.errors });
    }
    const { firstName, lastName, email } = validation.data;

    /* --- STEP 2: is there even a file? ---------------------------------- */
    if (!req.file) {
      return res.status(422).json({
        ok: false,
        errors: { resume: 'Please attach your CV or resume.' },
      });
    }

    /* --- STEP 3: is the file genuinely what it claims to be? ------------
     *
     * Also done on the plaintext, and it must be. Once encrypted, a PDF and an
     * .exe are both indistinguishable random bytes - there would be no signature
     * left to inspect. Inspect first, encrypt second. */
    const inspection = inspectResume(req.file);
    if (!inspection.ok) {
      return res.status(415).json({ ok: false, errors: { resume: inspection.message } });
    }

    /* --- STEP 4: encrypt ----------------------------------------------- */

    // Each of these gets its own fresh random IV - see src/crypto.js for why
    // that is not optional.
    const encFirst = cryptoModule.encryptField(keys, firstName);
    const encLast = cryptoModule.encryptField(keys, lastName);
    const encEmail = cryptoModule.encryptField(keys, email);

    /* The blind index. This is what makes the encrypted email findable and
     * uniquely constrained. Computed from the NORMALISED email (validators.js
     * already lower-cased and trimmed it) - the normalisation must be identical
     * every time or lookups silently miss. */
    const emailBlindIndex = cryptoModule.blindIndex(keys, email);

    // Filename is personal data too: "Hamza_Tahir_CV.pdf" identifies someone.
    const encFilename = cryptoModule.encryptField(
      keys,
      req.file.originalname.slice(0, 255)
    );

    // Keyed fingerprint of the PLAINTEXT bytes, for duplicate detection.
    const contentFingerprint = storage.fingerprint(req.file.buffer);

    const storedFilename = storage.generateStoredFilename(inspection.extension);
    const plaintextSize = req.file.buffer.length;

    /* --- STEP 5: one atomic unit of work ------------------------------- */
    /* Keep the transaction AND its post-commit signed checkpoint inside the
     * same audit-writer boundary used by login events. The DB row lock alone
     * ends at COMMIT; without this wider boundary a parallel login/probe could
     * start while this request is still advancing logs/audit-head.json and see a
     * harmless-but-fatal one-entry lag. */
    const result = await audit.runSerializedWrite(async () => {
      const committedResult = await withTransaction(async (conn) => {
      /* 5a. INSERT-OR-UPDATE the candidate, keyed on the BLIND INDEX.
       *
       * THIS IS THE PART ENCRYPTION CHANGES MOST. The unencrypted version keyed
       * this upsert on the `email` column's UNIQUE index. That column no longer
       * exists in a usable form - `email_ct` differs on every encryption, so a
       * UNIQUE index on it would never detect a duplicate.
       *
       * So the conflict is detected on `uq_candidates_email_blind_index` instead.
       * Because the blind index is deterministic, the same address always produces
       * the same 64 characters, and MySQL's ON DUPLICATE KEY behaviour works
       * exactly as it did before. Atomic, and race-free: two simultaneous requests
       * for the same email cannot both insert.
       *
       * THE `id = LAST_INSERT_ID(id)` TRICK: normally `insertId` is only set when
       * a row is actually inserted; on the UPDATE path it would be 0 and we would
       * not know which candidate we just touched. Assigning LAST_INSERT_ID(id)
       * sets the connection's "last insert id" to the EXISTING row's id, so
       * `insertId` is correct in both cases. Standard MySQL idiom for an
       * upsert-and-return-the-id.
       *
       * Note the row_mac is recomputed on the update path too - it has to be,
       * since the ciphertext it covers has changed. */
      const rowMac = candidateRowMac({
        emailBlindIndex,
        firstNameIv: encFirst.iv, firstNameCt: encFirst.ct,
        lastNameIv: encLast.iv, lastNameCt: encLast.ct,
        emailIv: encEmail.iv, emailCt: encEmail.ct,
      });

      const [candidateResult] = await conn.execute(
        `INSERT INTO candidates
              (first_name_ct, first_name_iv,
               last_name_ct,  last_name_iv,
               email_ct,      email_iv,
               email_blind_index, row_mac)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
              first_name_ct = ?, first_name_iv = ?,
              last_name_ct  = ?, last_name_iv  = ?,
              email_ct      = ?, email_iv      = ?,
              row_mac       = ?,
              id            = LAST_INSERT_ID(id)`,
        [
          encFirst.ct, encFirst.iv, encLast.ct, encLast.iv,
          encEmail.ct, encEmail.iv, emailBlindIndex, rowMac,
          // repeated for the UPDATE clause
          encFirst.ct, encFirst.iv, encLast.ct, encLast.iv,
          encEmail.ct, encEmail.iv, rowMac,
        ]
      );

      const candidateId = candidateResult.insertId;

      /* 5b. Is this a first-time applicant, or someone sending an updated CV?
       *
       * Answered by counting the CVs already on file. Zero means brand new.
       *
       * WHY NOT USE affectedRows? It is the obvious-looking approach and it is
       * subtly WRONG. MySQL documents affectedRows for ON DUPLICATE KEY UPDATE as
       * 1 = inserted, 2 = updated, 0 = matched but unchanged. But mysql2 connects
       * with CLIENT_FOUND_ROWS enabled by default, which switches MySQL from
       * reporting CHANGED rows to reporting FOUND rows - so "matched but
       * unchanged" reports 1, exactly like a fresh insert.
       *
       * Verified on this server: first insert gives 1, unchanged repeat also gives
       * 1, only a genuine value change gives 2. Counting the rows we care about is
       * unambiguous, and this query is index-backed. */
      const [[{ existingCount }]] = await conn.execute(
        'SELECT COUNT(*) AS existingCount FROM resumes WHERE candidate_id = ?',
        [candidateId]
      );
      const isReturningCandidate = existingCount > 0;

      /* 5c. Have we already got this exact file from this person?
       *
       * Compares the keyed fingerprint of the CONTENTS, not the filename - so
       * "cv.pdf" renamed to "cv_final.pdf" is still recognised as the same bytes.
       * Uses idx_resumes_fingerprint (candidate_id, content_fingerprint), so it is
       * a single index seek.
       *
       * Runs INSIDE the transaction so it sees a consistent snapshot. */
      const [duplicates] = await conn.execute(
        `SELECT id, uploaded_at
           FROM resumes
          WHERE candidate_id = ? AND content_fingerprint = ?
          LIMIT 1`,
        [candidateId, contentFingerprint]
      );

      if (duplicates.length > 0) {
        // Not an error - the candidate's data IS on file. We commit (the name
        // refresh from 5a is worth keeping) and skip writing a second copy.
        const auditHead = await audit.append(conn, {
          eventType: audit.EVENT.SUBMISSION_DUPLICATE,
          outcome: audit.OUTCOME.OK,
          actor: req.user && req.user.email,
          sessionId: (req.user && req.user.jti) || null,
          ip: req.ip,
          userAgent: req.get('user-agent'),
          detail: { candidateId, existingResumeId: duplicates[0].id },
        });
        return {
          status: 'duplicate',
          candidateId,
          isReturningCandidate,
          existingResume: duplicates[0],
          auditHead,
        };
      }

      /* 5d/5e. Encrypt and write the file FIRST, then insert the row.
       *
       * NOTE THIS IS THE OPPOSITE ORDER from the unencrypted version, and the
       * reason is specific to encryption: the row has to store the file's MAC and
       * its encrypted size, and neither value exists until the file has actually
       * been encrypted. So the write must come first.
       *
       * Consistency is still guaranteed, because both steps are inside the
       * transaction and we have not committed yet. If the INSERT fails, the catch
       * block below deletes the file we just wrote. */
      const written = await storage.writeEncryptedFile(storedFilename, req.file.buffer);
      writtenFilename = storedFilename; // now the catch block knows to clean up

      const resumeMac = resumeRowMac({
        candidateId,
        storedFilename,
        filenameIv: encFilename.iv,
        filenameCt: encFilename.ct,
        contentFingerprint,
        fileMac: written.macHex,
        fileSizeBytes: plaintextSize,
      });

      const [resumeResult] = await conn.execute(
        `INSERT INTO resumes
              (candidate_id, original_filename_ct, original_filename_iv,
               stored_filename, file_extension, mime_type,
               file_size_bytes, encrypted_size_bytes,
               content_fingerprint, file_mac, row_mac)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          candidateId,
          encFilename.ct,
          encFilename.iv,
          storedFilename,
          inspection.extension,
          // OUR verified MIME type, never the browser's claim.
          inspection.mimeType,
          plaintextSize,
          written.encryptedSize,
          contentFingerprint,
          written.macHex,
          resumeMac,
        ]
      );

      /* 5f. THE AUDIT ENTRY, inside the same transaction.
       *
       * Login operations are strict too, through audit.recordRequired(). Here the
       * database portion is even stronger because the business rows and audit row
       * share this exact transaction.
       *
       * Here the append shares the submission's transaction, so it is FAIL CLOSED:
       * if the entry cannot be written, the INSERTs roll back with it and the
       * submission does not happen. A stored CV with no record of who stored it
       * would be a gap in exactly the evidence this table exists to provide, and
       * the transaction gives us that guarantee for free.
       *
       * It also takes the chain head's lock, which serialises concurrent
       * submissions at this point. At this application's volume that costs nothing
       * measurable, and it is what stops two simultaneous appends forking the chain.
       *
       * ACTOR IS THE SIGNED-IN OPERATOR, not the candidate. The question the log
       * has to answer is "who did this", and the candidate's own details are
       * already in `candidates`. Copying the candidate's email in here as well
       * would spread the same personal data across another table for no gain -
       * candidateId links the two whenever the link is actually needed. */
      const auditHead = await audit.append(conn, {
        eventType: audit.EVENT.SUBMISSION_CREATED,
        outcome: audit.OUTCOME.OK,
        actor: req.user && req.user.email,
        sessionId: (req.user && req.user.jti) || null,
        ip: req.ip,
        userAgent: req.get('user-agent'),
        detail: {
          candidateId,
          resumeId: resumeResult.insertId,
          isReturningCandidate,
          fileType: inspection.label,
          fileSizeBytes: plaintextSize,
          encryptedSizeBytes: written.encryptedSize,
        },
      });

      return {
        status: 'created',
        candidateId,
        resumeId: resumeResult.insertId,
        isReturningCandidate,
        encryptedSize: written.encryptedSize,
        auditHead,
      };
      // withTransaction COMMITs here. Only now is any of it permanent.
      });

      dataCommitted = true;

      /* The out-of-database copy of the chain head, written AFTER the commit.
       *
       * The ordering is not incidental. Written before the commit, a rollback
       * would leave the file claiming a longer log than exists. A failed
       * post-commit write is reported as an operation failure and verifyChain()
       * treats the lag as fatal. The committed rows/file are preserved for
       * repair or retry. */
      try {
        await audit.syncHeadFile(committedResult.auditHead);
      } catch (err) {
        err.dataCommitted = true;
        err.auditCheckpointSyncFailed = true;
        throw err;
      }

      return committedResult;
    });

    /* --- STEP 6: reply -------------------------------------------------
     *
     * Note what is NOT in the response: nothing derived from the ciphertext, no
     * blind index, no MAC. The client has no business seeing internal crypto
     * material, and echoing a blind index back would let someone confirm whether
     * a given email is already on file. */
    if (result.status === 'duplicate') {
      return res.status(200).json({
        ok: true,
        duplicate: true,
        message:
          `We already have this exact CV on file for ${email} ` +
          `(received ${new Date(result.existingResume.uploaded_at).toLocaleString()}). ` +
          `Nothing further is needed - upload a different version if you have updated it.`,
        candidateId: result.candidateId,
      });
    }

    res.status(201)
      .location(`/api/submissions/${result.resumeId}`)
      .json({
        ok: true,
        duplicate: false,
        message: result.isReturningCandidate
          ? `Thanks ${firstName} - your updated CV has been added to your existing record.`
          : `Thanks ${firstName} - your CV has been received.`,
        candidateId: result.candidateId,
        resumeId: result.resumeId,
        fileType: inspection.label,
        fileSizeBytes: plaintextSize,
        encrypted: true,
      });
  } catch (err) {
    if (dataCommitted && err && typeof err === 'object') {
      err.dataCommitted = true;
    }

    /* --- CLEANUP ON FAILURE -------------------------------------------
     * Delete only a file whose database transaction definitely did not commit.
     * A post-commit checkpoint error is still returned as a failure, but its
     * referenced encrypted upload must remain exactly where the committed row
     * says it is. */
    if (writtenFilename) {
      let safeToDelete = !dataCommitted;

      if (dataCommitted) {
        const postCommitStage = err && err.auditCheckpointSyncFailed
          ? 'the signed audit checkpoint failed'
          : 'a later response step failed';
        console.error(
          `[submission] Data COMMIT succeeded but ${postCommitStage}; ` +
            `preserving committed upload ${writtenFilename}.`
        );
      }

      /* COMMIT may have succeeded even when the connection died before mysql2
       * received its acknowledgement. In that case deleting the file here would
       * leave a permanent resume row (and audit entry) pointing at nothing.
       * Reconcile through a fresh pooled connection. If that check itself cannot
       * run, preserve the encrypted file: an orphan can be investigated later,
       * while a deleted file cannot be reconstructed without a backup. */
      if (!dataCommitted && err.transactionCommitUncertain) {
        try {
          const rows = await query(
            'SELECT id FROM resumes WHERE stored_filename = ? LIMIT 1',
            [writtenFilename]
          );
          safeToDelete = rows.length === 0;
          if (!safeToDelete) {
            console.warn(
              `[submission] COMMIT acknowledgement was lost, but resume ${rows[0].id} exists; ` +
                `preserving ${writtenFilename}.`
            );
          }
        } catch (reconcileErr) {
          safeToDelete = false;
          console.error(
            `[submission] Could not determine whether an uncertain COMMIT stored ` +
              `${writtenFilename}: ${reconcileErr.message}. The encrypted file was preserved.`
          );
        }
      }

      if (safeToDelete) await storage.deleteQuietly(writtenFilename);
    }

    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({
        ok: false,
        error: 'That submission appears to already exist. Please refresh and try again.',
      });
    }
    if (err.code === 'ER_NO_REFERENCED_ROW_2') {
      return res
        .status(409)
        .json({ ok: false, error: 'Candidate record went missing mid-save. Please try again.' });
    }
    if (err.code === 'ER_DATA_TOO_LONG') {
      /* Worth a specific message: this is the error you get when a VARBINARY
       * column is too small for the ciphertext. Encryption makes values LONGER
       * (PKCS#7 padding rounds up to the next 16-byte block), so a column sized
       * for the plaintext will overflow. See the size notes in db/01_schema.sql. */
      return res.status(422).json({
        ok: false,
        error: 'One of the values you submitted is too long to store.',
      });
    }

    return next(err);
  }
});

module.exports = router;
