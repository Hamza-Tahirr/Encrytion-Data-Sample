/**
 * audit.js
 * ---------------------------------------------------------------------------
 * The tamper-evident activity log: who logged in, when, from where, and what
 * they did.
 *
 * ===========================================================================
 *  WHY THIS MODULE IS THE ANSWER TO "AN ADMIN MUST NOT BE ABLE TO DELETE"
 * ===========================================================================
 * Encryption answers "must not be able to SEE". Row MACs answer "must not be
 * able to CHANGE undetected". Neither answers "must not be able to DELETE", and
 * no encryption scheme can: DELETE and TRUNCATE never read row contents, so
 * there is no point in the operation where a key could be required.
 *
 * What CAN be guaranteed is that deletion is impossible to conceal. Every entry
 * here is chained to the one before it with a keyed HMAC:
 *
 *     entry_hash[n] = HMAC(audit-chain key, entry_hash[n-1] || fields[n])
 *
 * Remove an entry, reorder two, or alter a single byte, and every hash after that
 * point stops matching. `npm run audit:verify` walks the chain and names the exact
 * sequence number where reality diverges.
 *
 * The key is what makes this hold against an administrator. With a plain SHA-256
 * chain, deleting entries 5-10 and recomputing 11 onwards produces a log that
 * verifies perfectly - the arithmetic is public. HMAC means recomputation needs
 * ENCRYPTION_KEY, which the database does not have and a DBA cannot obtain from
 * it. So a DBA can destroy this log, but cannot forge one.
 *
 * And because every submission writes an entry, this table is the integrity
 * backstop for the entire database. Delete a candidate row and its audit entry
 * survives, recording that it existed. Delete the entry too and the chain breaks.
 *
 * ===========================================================================
 *  WHAT IS ENCRYPTED HERE, AND WHAT IS NOT
 * ===========================================================================
 * Encrypted (AES-256-CBC, per-value random IV, same as candidates):
 *     actor (the email), IP address, user agent, and the JSON detail blob.
 *
 * Not encrypted, and each for a stated reason:
 *     occurred_at  - you must be able to sort and range-filter by it.
 *     event_type   - about a dozen distinct values, so frequency analysis would
 *                    identify them even through a blind index. Encrypting it
 *                    without an index would mean decrypting the whole table to
 *                    answer "show me failed logins".
 *     outcome      - same argument, three values.
 *     session_id   - a random 16 hex characters. Not personal data on its own,
 *                    and it is what lets you group one session's activity.
 *
 * So the SHAPE of activity is visible to a DBA; the SUBSTANCE is not. That is a
 * deliberate line, not an oversight - see db/05_audit_log.sql for the full
 * argument.
 */

'use strict';

const fsp = require('node:fs/promises');
const path = require('node:path');

const config = require('./config');
const cryptoModule = require('./crypto');
const db = require('./db');

const keys = config.encryption.keys;

/* Where the out-of-database copy of the chain head lives. Git-ignored.
 *
 * This file is what closes the one blind spot a hash chain has: TAIL TRUNCATION.
 * A chain missing its last fifty entries is internally perfect - shorter, but
 * consistent - because nothing inside the log records how long it should be.
 * Keeping a signed copy of the head outside the database means a DBA who deletes
 * the tail leaves the two disagreeing, and cannot fix the file without the key. */
const HEAD_DIR = path.join(config.projectRoot, 'logs');
const HEAD_FILE = path.join(HEAD_DIR, 'audit-head.json');

/* Plaintext byte ceilings chosen to stay safely inside the corresponding
 * VARBINARY columns after AES-CBC adds PKCS#7 padding. These are BYTE limits,
 * not JavaScript character limits: one Unicode character may occupy four bytes. */
const FIELD_MAX_BYTES = Object.freeze({
  actor: 480,       // actor_ct VARBINARY(512)
  ip: 96,           // ip_ct VARBINARY(128)
  userAgent: 960,   // user_agent_ct VARBINARY(1024)
  detail: 4000,     // detail_ct VARBINARY(4096)
});

/* Serialises the COMPLETE in-process writer operation: database transaction
 * followed by its signed filesystem checkpoint.
 *
 * The database head row lock orders transactions, but it is released at COMMIT.
 * Without this wider boundary a second request can acquire that lock before the
 * first request has advanced the external checkpoint. Its append then (correctly)
 * sees "DB head N, file head N-1" and fails closed. Keeping the transaction and
 * checkpoint in one queue removes that benign race while retaining the fail-
 * closed behaviour for a genuinely missing, stale or forged checkpoint.
 *
 * Callers that append inside a business transaction (submissions.js) enter this
 * same queue through runSerializedWrite(). */
let auditWriteQueue = Promise.resolve();

/* Also serialise direct checkpoint calls defensively. All normal application
 * writers already hold auditWriteQueue, but maintenance code may call
 * syncHeadFile() after committing its own transaction. */
let headSyncQueue = Promise.resolve();

/* ===========================================================================
 * EVENT TYPES
 *
 * Deliberately a closed set. A free-text event type would drift into a dozen
 * spellings of the same thing and make the log unqueryable within a month.
 * ======================================================================== */

const EVENT = Object.freeze({
  LOGIN_CODE_REQUESTED: 'login.code_requested',
  LOGIN_CODE_DENIED: 'login.code_denied',
  LOGIN_CODE_DELIVERY_FAILED: 'login.code_delivery_failed',
  LOGIN_OK: 'login.ok',
  LOGIN_BAD_CODE: 'login.bad_code',
  LOGIN_CODE_LOCKED: 'login.code_locked',
  LOGIN_CODE_EXPIRED: 'login.code_expired',
  LOGIN_DENIED: 'login.denied',
  LOGOUT: 'login.logout',
  SUBMISSION_CREATED: 'submission.created',
  /* A duplicate is not a rejection and not a creation - it deserves its own type
   * rather than being squeezed into one of those with a flag in the detail. An
   * event type that means two different things is an event type you cannot filter
   * on. */
  SUBMISSION_DUPLICATE: 'submission.duplicate',
  SUBMISSION_REJECTED: 'submission.rejected',
  ADMIN_SURFACE_PROBED: 'security.admin_probe',
});

const OUTCOME = Object.freeze({
  OK: 'ok',
  DENIED: 'denied',
  FAILED: 'failed',
});

/* ===========================================================================
 * HELPERS
 * ======================================================================== */

/**
 * Format a Date the way MySQL stores DATETIME(3), in LOCAL time.
 *
 * This one function is used by BOTH the append path and the verify path, and that
 * is not a stylistic preference. The chain hash covers the timestamp, so if the
 * two paths formatted it even slightly differently - a different number of
 * fractional digits, UTC in one place and local in the other - every entry would
 * fail verification on a log nobody had touched. Sharing the formatter makes that
 * class of bug impossible rather than merely unlikely.
 *
 * Local time matches db.js's `timezone: 'local'` pool setting, so a Date written
 * here reads back as the same wall-clock time.
 */
function formatDateTime3(date) {
  const p = (n, width = 2) => String(n).padStart(width, '0');
  return (
    `${date.getFullYear()}-${p(date.getMonth() + 1)}-${p(date.getDate())} ` +
    `${p(date.getHours())}:${p(date.getMinutes())}:${p(date.getSeconds())}.` +
    `${p(date.getMilliseconds(), 3)}`
  );
}

/**
 * Truncate a string at a UTF-8 code-point boundary.
 *
 * Buffer.slice(maxBytes).toString('utf8') can cut a multi-byte character in half
 * and insert U+FFFD. Iterating code points is bounded by the small limits above
 * and guarantees the stored text is exactly a valid prefix of the input.
 */
function truncateUtf8(value, maxBytes) {
  const text = String(value === null || value === undefined ? '' : value);
  const originalBytes = Buffer.byteLength(text, 'utf8');
  if (originalBytes <= maxBytes) {
    return { value: text, truncated: false, originalBytes, storedBytes: originalBytes };
  }

  const out = [];
  let storedBytes = 0;
  for (const character of text) {
    const characterBytes = Buffer.byteLength(character, 'utf8');
    if (storedBytes + characterBytes > maxBytes) break;
    out.push(character);
    storedBytes += characterBytes;
  }

  return {
    value: out.join(''),
    truncated: true,
    originalBytes,
    storedBytes,
  };
}

/** Encrypt an optional bounded value into {ct, iv} plus truncation metadata. */
function sealOptional(value, maxBytes) {
  if (value === null || value === undefined || value === '') {
    return {
      ct: null,
      iv: null,
      value: null,
      truncated: false,
      originalBytes: 0,
      storedBytes: 0,
    };
  }
  const bounded = truncateUtf8(value, maxBytes);
  const { ct, iv } = cryptoModule.encryptField(keys, bounded.value);
  return { ct, iv, ...bounded };
}

function truncationInfo(sealed, maxBytes) {
  return sealed.truncated
    ? {
        originalBytes: sealed.originalBytes,
        storedBytes: sealed.storedBytes,
        maxBytes,
      }
    : null;
}

/**
 * Keep detail valid JSON even when it is too large. A raw byte-prefix would
 * often end halfway through a string and become undecryptable JSON, so an
 * oversized detail is replaced with a small, explicit omission record.
 */
function prepareDetail(detail, truncations) {
  let payload = detail;
  if (Object.keys(truncations).length > 0) {
    payload =
      detail && typeof detail === 'object' && !Array.isArray(detail)
        ? { ...detail, _auditTruncated: truncations }
        : { value: detail, _auditTruncated: truncations };
  }

  if (payload === null || payload === undefined) return null;

  const json = JSON.stringify(payload);
  if (json === undefined) return null;

  const originalBytes = Buffer.byteLength(json, 'utf8');
  if (originalBytes <= FIELD_MAX_BYTES.detail) return json;

  return JSON.stringify({
    _auditTruncated: {
      ...truncations,
      detail: {
        originalBytes,
        stored: 'omitted',
        maxBytes: FIELD_MAX_BYTES.detail,
      },
    },
  });
}

/**
 * The canonical field order for BOTH the row MAC and the chain hash.
 *
 * Defined once, in one place, and used by append() and verifyChain() alike. The
 * single most common way a construction like this breaks is the writer and the
 * verifier disagreeing about field order or about how NULL is represented - and
 * the symptom is a log that reports tampering when nothing was tampered with,
 * which trains you to ignore the alarm. One shared function, no second opinion.
 */
function canonicalParts(row) {
  return [
    String(row.seq),
    row.occurredAt, // already the canonical string
    row.eventType,
    row.outcome,
    row.actorCt,
    row.actorIv,
    row.actorBlindIndex,
    row.sessionId,
    row.ipCt,
    row.ipIv,
    row.userAgentCt,
    row.userAgentIv,
    row.detailCt,
    row.detailIv,
  ];
}

/** Pull the client's IP, preferring the socket over any spoofable header. */
function clientIp(req) {
  if (!req) return null;
  /* req.ip already respects Express's `trust proxy` setting, which this app leaves
   * off - so it is the socket address, not an X-Forwarded-For value a client can
   * simply invent. If this ever runs behind a real reverse proxy, enable trust
   * proxy in server.js rather than reading the header here. */
  return req.ip || (req.socket && req.socket.remoteAddress) || null;
}

/* ===========================================================================
 * APPEND
 * ======================================================================== */

/**
 * Append one entry, on a connection the caller controls.
 *
 * MUST be called inside a transaction. It takes the head row's lock, so appends
 * take their turn and the chain cannot fork - two concurrent appends reading the
 * same head would otherwise both claim the same predecessor, and verification
 * would fail on a log nobody tampered with.
 *
 * @returns {{seq: number, entryHash: string, headMac: string}} for syncHeadFile()
 */
async function append(conn, entry) {
  const {
    eventType,
    outcome = OUTCOME.OK,
    actor = null,
    ip = null,
    userAgent = null,
    sessionId = null,
    detail = null,
  } = entry;

  if (!eventType) throw new Error('audit.append: eventType is required.');

  /* THE LOCK. FOR UPDATE holds this row until the transaction ends, so a second
   * append blocks here rather than reading a head that is about to change. */
  const [[head]] = await conn.execute(
    'SELECT `last_seq`, `last_entry_hash`, `head_mac` FROM `audit_chain_head` WHERE `id` = 1 FOR UPDATE'
  );

  if (!head) {
    throw new Error(
      'audit_chain_head has no row. The audit schema is not installed correctly - ' +
        'run: npm run db:setup'
    );
  }

  const headSeq = Number(head.last_seq);
  const prevHash = head.last_entry_hash;
  if (!Number.isSafeInteger(headSeq) || headSeq < 0) {
    throw new Error(`Audit head has an invalid last_seq: ${String(head.last_seq)}.`);
  }

  const isUnwrittenGenesis =
    headSeq === 0 &&
    prevHash === cryptoModule.AUDIT_GENESIS_HASH &&
    (head.head_mac === '' || head.head_mac === null);

  if (headSeq === 0 && !isUnwrittenGenesis) {
    throw new Error('Audit head at seq 0 is not the unwritten genesis value. Refusing to extend it.');
  }

  if (
    headSeq > 0 &&
    !cryptoModule.macMatches(
      head.head_mac,
      cryptoModule.signAuditHead(keys, headSeq, prevHash)
    )
  ) {
    throw new Error(
      `Audit head MAC does not verify at seq ${headSeq}. ` +
        'The head was altered or the encryption key changed; refusing to append.'
    );
  }

  /* Validate the ACTUAL newest row, not merely a row at headSeq. This catches a
   * deleted tail, a head rolled backwards while newer rows remain, and an empty
   * log paired with a non-empty head before this append can sign over the damage. */
  const [tailRows] = await conn.execute(
    'SELECT `seq`, `entry_hash` FROM `audit_log` ORDER BY `seq` DESC LIMIT 1'
  );
  const tail = tailRows[0] || null;

  if (headSeq === 0 && tail) {
    throw new Error(
      `Audit head says the log is empty, but audit_log ends at seq ${tail.seq}. ` +
        'Refusing to append to an inconsistent chain.'
    );
  }
  if (headSeq > 0) {
    const tailSeq = tail && Number(tail.seq);
    if (
      !tail ||
      !Number.isSafeInteger(tailSeq) ||
      tailSeq !== headSeq ||
      !cryptoModule.macMatches(tail.entry_hash, prevHash)
    ) {
      throw new Error(
        `Audit head points to seq ${headSeq}, but the actual audit_log tail does not match it. ` +
          'Entries may have been deleted or the head may have been rolled back; refusing to append.'
      );
    }
  }

  /* The signed file is a prerequisite, not merely an output. Otherwise an
   * attacker could delete the tail, replay an older valid DB head, remove the
   * external checkpoint, and wait for the next append to mint a new checkpoint
   * over the shortened history. Refuse to extend any non-empty chain unless its
   * independent witness is present, valid, and exactly current. */
  const externalHead = await readHeadFile();
  if (headSeq === 0) {
    if (externalHead) {
      throw new Error(
        'Audit database is at genesis but an external signed checkpoint already exists. ' +
          'Refusing to overwrite possible rollback evidence.'
      );
    }
  } else {
    if (!externalHead) {
      throw new Error(
        `Audit log is at seq ${headSeq}, but ${HEAD_FILE} is missing. ` +
          'Refusing to extend a chain whose independent checkpoint was removed.'
      );
    }
    if (
      !cryptoModule.macMatches(
        externalHead.head_mac,
        cryptoModule.signAuditHead(keys, externalHead.seq, externalHead.entry_hash)
      )
    ) {
      throw new Error('The external audit checkpoint MAC is invalid; refusing to append.');
    }
    if (
      externalHead.seq !== headSeq ||
      !cryptoModule.macMatches(externalHead.entry_hash, prevHash)
    ) {
      throw new Error(
        `The external audit checkpoint is at seq ${externalHead.seq}, while the database ` +
          `head is at seq ${headSeq}. Refusing to append until the integrity incident is resolved.`
      );
    }
  }

  const seq = headSeq + 1;

  const actorSealed = sealOptional(actor, FIELD_MAX_BYTES.actor);
  const ipSealed = sealOptional(ip, FIELD_MAX_BYTES.ip);
  const uaSealed = sealOptional(userAgent, FIELD_MAX_BYTES.userAgent);

  const truncations = {};
  const actorTruncation = truncationInfo(actorSealed, FIELD_MAX_BYTES.actor);
  const ipTruncation = truncationInfo(ipSealed, FIELD_MAX_BYTES.ip);
  const uaTruncation = truncationInfo(uaSealed, FIELD_MAX_BYTES.userAgent);
  if (actorTruncation) truncations.actor = actorTruncation;
  if (ipTruncation) truncations.ip = ipTruncation;
  if (uaTruncation) truncations.userAgent = uaTruncation;

  const detailSealed = sealOptional(
    prepareDetail(detail, truncations),
    FIELD_MAX_BYTES.detail
  );

  const row = {
    seq,
    occurredAt: formatDateTime3(new Date()),
    eventType,
    outcome,
    actorCt: actorSealed.ct,
    actorIv: actorSealed.iv,
    /* Audit actors have their own index key. Reusing the candidates index would
     * let a database reader identify candidate rows by probing the login form. */
    actorBlindIndex:
      actor === null || actor === undefined || actor === ''
        ? null
        : cryptoModule.auditActorBlindIndex(keys, actor),
    sessionId,
    ipCt: ipSealed.ct,
    ipIv: ipSealed.iv,
    userAgentCt: uaSealed.ct,
    userAgentIv: uaSealed.iv,
    detailCt: detailSealed.ct,
    detailIv: detailSealed.iv,
  };

  const parts = canonicalParts(row);
  const rowMac = cryptoModule.computeRowMac(keys, parts);
  const entryHash = cryptoModule.auditEntryHash(keys, prevHash, parts);

  await conn.execute(
    `INSERT INTO audit_log
       (seq, occurred_at, event_type, outcome,
        actor_ct, actor_iv, actor_blind_index, session_id,
        ip_ct, ip_iv, user_agent_ct, user_agent_iv,
        detail_ct, detail_iv,
        row_mac, prev_hash, entry_hash)
     VALUES (?,?,?,?, ?,?,?,?, ?,?,?,?, ?,?, ?,?,?)`,
    [
      row.seq, row.occurredAt, row.eventType, row.outcome,
      row.actorCt, row.actorIv, row.actorBlindIndex, row.sessionId,
      row.ipCt, row.ipIv, row.userAgentCt, row.userAgentIv,
      row.detailCt, row.detailIv,
      rowMac, prevHash, entryHash,
    ]
  );

  const headMac = cryptoModule.signAuditHead(keys, seq, entryHash);

  const [headUpdate] = await conn.execute(
    'UPDATE `audit_chain_head` SET `last_seq` = ?, `last_entry_hash` = ?, `head_mac` = ? WHERE `id` = 1',
    [seq, entryHash, headMac]
  );
  if (!headUpdate || headUpdate.affectedRows !== 1) {
    throw new Error('Audit head update did not affect exactly one row; rolling back the append.');
  }

  return { seq, entryHash, headMac };
}

/**
 * Append in an independent transaction and durably advance the signed external
 * checkpoint. User-visible security operations call this strict API and refuse
 * success if EITHER step fails.
 *
 * The database commit necessarily happens before the file update. If the latter
 * fails, the audit entry itself may already be durable; the tagged error tells
 * callers and operators exactly that instead of pretending the whole operation
 * rolled back.
 */
async function recordRequired(entry) {
  return runSerializedWrite(async () => {
    let result;

    try {
      result = await db.withTransaction((conn) => append(conn, entry));
    } catch (cause) {
      const err = cause instanceof Error ? cause : new Error(String(cause));
      err.auditRequired = true;
      err.auditStage = 'database';
      throw err;
    }

    try {
      await syncHeadFile(result);
      return result;
    } catch (cause) {
      const err = cause instanceof Error ? cause : new Error(String(cause));
      err.auditRequired = true;
      err.auditStage = 'checkpoint';
      err.auditEntryCommitted = result;
      throw err;
    }
  });
}

/**
 * Run one complete audit-writing operation at a time in this Node process.
 *
 * The callback normally includes both the transaction containing append() and
 * the post-commit syncHeadFile() call. The queue is deliberately kept usable
 * after a failure, while the failing caller still receives the original error.
 */
function runSerializedWrite(work) {
  if (typeof work !== 'function') {
    throw new TypeError('runSerializedWrite requires an async callback.');
  }
  const operation = auditWriteQueue.then(work);
  auditWriteQueue = operation.catch(() => null);
  return operation;
}

/**
 * Best-effort wrapper for observations that must not control the underlying
 * action (for example, a denied probe against a non-existent admin surface).
 * Authentication, logout and other user operations use recordRequired().
 */
async function record(entry) {
  try {
    return await recordRequired(entry);
  } catch (err) {
    const state = err.auditEntryCommitted
      ? 'The database entry committed, but the signed external checkpoint did NOT advance.'
      : 'No durable audit entry was confirmed.';
    console.error(
      `[audit] FAILED to record ${entry && entry.eventType}: ${err.message}\n` +
        `        ${state}`
    );
    return null;
  }
}

/** Convenience: build an entry from an Express request. */
function fromRequest(req, entry) {
  return {
    ...entry,
    ip: entry.ip !== undefined ? entry.ip : clientIp(req),
    userAgent:
      entry.userAgent !== undefined ? entry.userAgent : (req && req.get && req.get('user-agent')) || null,
  };
}

/* ===========================================================================
 * THE OUT-OF-DATABASE HEAD
 * ======================================================================== */

/**
 * Write the signed head outside the database.
 *
 * CALLED AFTER COMMIT, never before, and the ordering is deliberate. If the file
 * were written first and the transaction then rolled back, the file would claim a
 * longer log than exists and verification would report a tail truncation that
 * never happened. Written after commit, the file can only ever lag reality. That
 * lag is still a durability failure: verifyChain() treats any non-zero lag as
 * fatal so an operation can never claim a complete external witness when its
 * checkpoint write actually failed.
 */
function validateHeadFileShape(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Audit head file must contain one JSON object.');
  }
  if (!Number.isSafeInteger(parsed.seq) || parsed.seq < 0) {
    throw new Error('Audit head file has an invalid seq.');
  }
  if (
    typeof parsed.entry_hash !== 'string' ||
    !/^[0-9a-fA-F]{64}$/.test(parsed.entry_hash)
  ) {
    throw new Error('Audit head file has an invalid entry_hash.');
  }
  if (
    typeof parsed.head_mac !== 'string' ||
    !/^[0-9a-fA-F]{64}$/.test(parsed.head_mac)
  ) {
    throw new Error('Audit head file has an invalid head_mac.');
  }
  return parsed;
}

/** Read the external head. Missing is normal only for an unwritten log; malformed
 * or unreadable is evidence/operational failure and therefore throws. */
async function readHeadFile() {
  let text;
  try {
    text = await fsp.readFile(HEAD_FILE, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new Error(`Cannot read audit head file ${HEAD_FILE}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(`Audit head file ${HEAD_FILE} is malformed JSON: ${err.message}`);
  }
  return validateHeadFileShape(parsed);
}

async function syncHeadFileOnce(headInfo) {
  const next = validateHeadFileShape({
    seq: headInfo.seq,
    entry_hash: headInfo.entryHash,
    head_mac: headInfo.headMac,
  });
  if (
    !cryptoModule.macMatches(
      next.head_mac,
      cryptoModule.signAuditHead(keys, next.seq, next.entry_hash)
    )
  ) {
    throw new Error('Refusing to write an audit checkpoint whose MAC does not verify.');
  }

  await fsp.mkdir(HEAD_DIR, { recursive: true });
  const current = await readHeadFile();
  if (!current && next.seq > 1) {
    throw new Error(
      `Refusing to recreate a missing audit checkpoint at seq ${next.seq}. ` +
        'A non-empty chain must already have its independent signed witness.'
    );
  }
  if (current) {
    if (
      !cryptoModule.macMatches(
        current.head_mac,
        cryptoModule.signAuditHead(keys, current.seq, current.entry_hash)
      )
    ) {
      throw new Error('Existing audit head file has an invalid MAC; refusing to overwrite evidence.');
    }
    if (current.seq > next.seq) {
      return current; // a slower, older post-commit writer must never move the checkpoint back
    }
    if (current.seq === next.seq) {
      if (!cryptoModule.macMatches(current.entry_hash, next.entry_hash)) {
        throw new Error(
          `Audit checkpoint fork at seq ${next.seq}; refusing to replace a different signed hash.`
        );
      }
      return current;
    }
  }

  const document = {
    _comment:
      'Signed copy of the audit chain head, kept outside the database so that ' +
      'deleting the newest entries cannot be concealed. head_mac is an HMAC ' +
      'over (seq, entry_hash) - it cannot be recomputed without ENCRYPTION_KEY.',
    ...next,
    written_at: new Date().toISOString(),
  };
  const bytes = JSON.stringify(document, null, 2) + '\n';
  const tempFile = path.join(
    HEAD_DIR,
    `.audit-head.${process.pid}.${cryptoModule.randomToken(8)}.tmp`
  );

  let handle = null;
  try {
    handle = await fsp.open(tempFile, 'wx', 0o600);
    await handle.writeFile(bytes, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await fsp.rename(tempFile, HEAD_FILE);
  } finally {
    if (handle) await handle.close().catch(() => {});
    await fsp.unlink(tempFile).catch((err) => {
      if (err.code !== 'ENOENT') {
        console.error(`[audit] Could not remove temporary checkpoint ${tempFile}: ${err.message}`);
      }
    });
  }

  return document;
}

async function syncHeadFile(headInfo) {
  if (!headInfo) {
    throw new Error('Cannot sync the audit checkpoint without committed head information.');
  }

  const operation = headSyncQueue.then(() => syncHeadFileOnce(headInfo));
  /* Keep the queue usable after one failure while returning that failure to this
   * caller. Security-sensitive callers must not mistake a failed checkpoint for a
   * durable audit record. */
  headSyncQueue = operation.catch(() => null);
  return operation;
}

/**
 * Reconcile only rows explicitly named by trustworthy submission.created audit
 * events. Existing rows from before the audit feature have no such event and are
 * deliberately ignored, so enabling the verifier does not label legacy data as
 * an unaudited insertion.
 */
async function reconcileSubmissionReferences(references) {
  const problems = [];
  const candidateCache = new Map();
  const seenResumeIds = new Map();

  for (const ref of references) {
    if (seenResumeIds.has(ref.resumeId)) {
      const prior = seenResumeIds.get(ref.resumeId);
      problems.push({
        seq: ref.seq,
        kind: 'submission-reference-duplicate',
        detail:
          `Resume ${ref.resumeId} is claimed by more than one submission.created event ` +
          `(first seen at seq ${prior}).`,
      });
      continue;
    }
    seenResumeIds.set(ref.resumeId, ref.seq);

    let candidateExists = candidateCache.get(ref.candidateId);
    if (candidateExists === undefined) {
      const candidateRows = await db.query(
        'SELECT `id` FROM `candidates` WHERE `id` = ? LIMIT 1',
        [ref.candidateId]
      );
      candidateExists = candidateRows.length === 1;
      candidateCache.set(ref.candidateId, candidateExists);
    }
    if (!candidateExists) {
      problems.push({
        seq: ref.seq,
        kind: 'submission-candidate-missing',
        detail:
          `Audit entry records candidate ${ref.candidateId}, but that candidate row is missing.`,
      });
    }

    const resumeRows = await db.query(
      'SELECT `id`, `candidate_id`, `stored_filename` FROM `resumes` WHERE `id` = ? LIMIT 1',
      [ref.resumeId]
    );
    const resume = resumeRows[0] || null;
    if (!resume) {
      problems.push({
        seq: ref.seq,
        kind: 'submission-resume-missing',
        detail: `Audit entry records resume ${ref.resumeId}, but that resume row is missing.`,
      });
      continue;
    }

    if (Number(resume.candidate_id) !== ref.candidateId) {
      problems.push({
        seq: ref.seq,
        kind: 'submission-owner-mismatch',
        detail:
          `Audit entry binds resume ${ref.resumeId} to candidate ${ref.candidateId}, ` +
          `but the row now belongs to candidate ${resume.candidate_id}.`,
      });
    }

    const filename = resume.stored_filename;
    if (
      typeof filename !== 'string' ||
      filename === '' ||
      path.basename(filename) !== filename
    ) {
      problems.push({
        seq: ref.seq,
        kind: 'submission-file-path-invalid',
        detail: `Resume ${ref.resumeId} has an unsafe or invalid stored filename.`,
      });
      continue;
    }

    const uploadRoot = path.resolve(config.upload.dir);
    const filePath = path.resolve(uploadRoot, filename);
    if (!filePath.startsWith(uploadRoot + path.sep)) {
      problems.push({
        seq: ref.seq,
        kind: 'submission-file-path-invalid',
        detail: `Resume ${ref.resumeId} resolves outside the uploads directory.`,
      });
      continue;
    }

    try {
      const stat = await fsp.stat(filePath);
      if (!stat.isFile()) {
        problems.push({
          seq: ref.seq,
          kind: 'submission-file-missing',
          detail: `Resume ${ref.resumeId} does not point to a regular file on disk.`,
        });
      }
    } catch (err) {
      problems.push({
        seq: ref.seq,
        kind: err.code === 'ENOENT' ? 'submission-file-missing' : 'submission-file-unreadable',
        detail:
          err.code === 'ENOENT'
            ? `Encrypted file for resume ${ref.resumeId} is missing.`
            : `Encrypted file for resume ${ref.resumeId} could not be inspected: ${err.code || err.message}.`,
      });
    }
  }

  return problems;
}

/* ===========================================================================
 * VERIFY
 * ======================================================================== */

/**
 * Walk the whole chain and report every problem found.
 *
 * Five independent checks, because each catches something the others miss:
 *
 *   1. ROW MAC          - a single field edited in place.
 *   2. CHAIN LINK       - prev_hash not matching the previous entry's hash:
 *                         an entry deleted, inserted, or reordered.
 *   3. ENTRY HASH       - the stored hash not matching a recomputation of the
 *                         row: the row was edited AND its hash updated by someone
 *                         who does not have the key.
 *   4. SEQUENCE GAP     - independent corroboration. seq is assigned under the
 *                         head lock and rolls back with its transaction, so
 *                         unlike an AUTO_INCREMENT column it is genuinely
 *                         contiguous, and a gap means a row is gone.
 *   5. HEAD AGREEMENT   - the in-database head and the signed file outside it
 *                         must both agree with where the chain actually ends.
 *                         This is the only check that catches TAIL TRUNCATION.
 *
 * @returns {{ok: boolean, entries: number, problems: Array, head: object}}
 */
async function verifyChain(options = {}) {
  const { limit = null } = options;

  const rows = await db.query(
    `SELECT seq, occurred_at, event_type, outcome,
            actor_ct, actor_iv, actor_blind_index, session_id,
            ip_ct, ip_iv, user_agent_ct, user_agent_iv,
            detail_ct, detail_iv,
            row_mac, prev_hash, entry_hash
       FROM audit_log
      ORDER BY seq ASC` + (limit ? ` LIMIT ${Number(limit)}` : '')
  );

  const problems = [];
  const submissionReferences = [];
  let previousHash = cryptoModule.AUDIT_GENESIS_HASH;
  let expectedSeq = 1;

  for (const r of rows) {
    const seq = Number(r.seq);
    let sequenceOk = true;

    if (seq !== expectedSeq) {
      sequenceOk = false;
      problems.push({
        seq,
        kind: 'sequence-gap',
        detail:
          `Expected seq ${expectedSeq} but found ${seq}. ` +
          `${seq - expectedSeq} entr${seq - expectedSeq === 1 ? 'y' : 'ies'} deleted.`,
      });
      expectedSeq = seq; // resynchronise so one gap does not report every later row
    }
    expectedSeq += 1;

    const row = {
      seq,
      /* Reformat the Date mysql2 handed back through the SAME formatter used when
       * writing, so the bytes hashed here are the bytes hashed then. */
      occurredAt:
        r.occurred_at instanceof Date ? formatDateTime3(r.occurred_at) : String(r.occurred_at),
      eventType: r.event_type,
      outcome: r.outcome,
      actorCt: r.actor_ct,
      actorIv: r.actor_iv,
      actorBlindIndex: r.actor_blind_index,
      sessionId: r.session_id,
      ipCt: r.ip_ct,
      ipIv: r.ip_iv,
      userAgentCt: r.user_agent_ct,
      userAgentIv: r.user_agent_iv,
      detailCt: r.detail_ct,
      detailIv: r.detail_iv,
    };

    const parts = canonicalParts(row);

    const rowMacOk = cryptoModule.macMatches(
      r.row_mac,
      cryptoModule.computeRowMac(keys, parts)
    );
    if (!rowMacOk) {
      problems.push({
        seq,
        kind: 'row-mac',
        detail: 'This entry\'s own fields do not match its MAC - a field was edited in place.',
      });
    }

    const chainLinkOk = r.prev_hash === previousHash;
    if (!chainLinkOk) {
      problems.push({
        seq,
        kind: 'chain-break',
        detail:
          `prev_hash points at ${String(r.prev_hash).slice(0, 12)}... but the previous ` +
          `entry hashes to ${previousHash.slice(0, 12)}.... An entry was removed, ` +
          `inserted or reordered here.`,
      });
    }

    const recomputed = cryptoModule.auditEntryHash(keys, r.prev_hash, parts);
    const entryHashOk = cryptoModule.macMatches(r.entry_hash, recomputed);
    if (!entryHashOk) {
      problems.push({
        seq,
        kind: 'entry-hash',
        detail: 'The stored entry hash is not what this row hashes to.',
      });
    }

    /* Only authenticated, correctly linked creation entries are allowed to make
     * assertions about business state. A corrupted audit row already produces a
     * fatal integrity problem above and is never decrypted or trusted here. */
    if (
      !limit &&
      sequenceOk &&
      rowMacOk &&
      chainLinkOk &&
      entryHashOk &&
      r.event_type === EVENT.SUBMISSION_CREATED &&
      r.outcome === OUTCOME.OK
    ) {
      try {
        if (!r.detail_ct || !r.detail_iv) {
          throw new Error('detail is absent');
        }
        const parsed = JSON.parse(
          cryptoModule.decryptField(keys, r.detail_ct, r.detail_iv)
        );
        const candidateId = Number(parsed && parsed.candidateId);
        const resumeId = Number(parsed && parsed.resumeId);
        if (
          !Number.isSafeInteger(candidateId) ||
          candidateId <= 0 ||
          !Number.isSafeInteger(resumeId) ||
          resumeId <= 0
        ) {
          throw new Error('candidateId or resumeId is invalid');
        }
        submissionReferences.push({ seq, candidateId, resumeId });
      } catch (err) {
        problems.push({
          seq,
          kind: 'submission-detail-invalid',
          detail:
            `A valid submission.created entry cannot be reconciled because its encrypted ` +
            `detail is unusable (${err.message}).`,
        });
      }
    }

    /* Continue from the STORED hash, not the recomputed one. If the row was
     * tampered with, following the stored value means the break is reported once,
     * here, instead of cascading a false failure onto every later entry. */
    previousHash = r.entry_hash;
  }

  /* --- head checks: the only ones that catch tail truncation --------------- */

  const [dbHead] = await db.query(
    'SELECT last_seq, last_entry_hash, head_mac FROM audit_chain_head WHERE id = 1'
  );

  const lastRow = rows.length ? rows[rows.length - 1] : null;
  const actualSeq = lastRow ? Number(lastRow.seq) : 0;
  const actualHash = lastRow ? lastRow.entry_hash : cryptoModule.AUDIT_GENESIS_HASH;
  const rowHashBySeq = new Map(rows.map((row) => [Number(row.seq), row.entry_hash]));
  const hashAtSeq = (seq) =>
    seq === 0 ? cryptoModule.AUDIT_GENESIS_HASH : rowHashBySeq.get(seq);

  if (!dbHead) {
    problems.push({ seq: null, kind: 'head-missing', detail: 'audit_chain_head has no row.' });
  } else if (!limit) {
    const dbHeadSeq = Number(dbHead.last_seq);
    if (!Number.isSafeInteger(dbHeadSeq) || dbHeadSeq < 0) {
      problems.push({
        seq: null,
        kind: 'head-seq-invalid',
        detail: `The database head has an invalid last_seq: ${String(dbHead.last_seq)}.`,
      });
    } else if (dbHeadSeq !== actualSeq) {
      problems.push({
        seq: actualSeq,
        kind: 'head-mismatch',
        detail:
          `The head row says the log ends at seq ${dbHead.last_seq}, but the last entry ` +
          `present is ${actualSeq}. ${
            dbHeadSeq > actualSeq
              ? 'The newest entries have been DELETED.'
              : 'Entries exist beyond the head - the head was rolled back or edited.'
          }`,
      });
    }
    /* THE GENESIS EXEMPTION.
     *
     * db/05_audit_log.sql seeds the head row with an EMPTY head_mac, because SQL
     * cannot compute one - the key lives in the encrypted app vault, not in the database. So on a
     * brand-new installation the head is (last_seq = 0, genesis hash, mac = '').
     *
     * Without this exemption, `npm run audit:verify` reports tampering on a log
     * that has never been written to. That is the worst possible failure mode for
     * a verifier: the first thing a new user sees is a false alarm, and they learn
     * that the alarm means nothing. Caught by the smoke test on the very first run.
     *
     * Is the exemption itself abusable? An attacker would have to delete every
     * entry AND reset the head to zero to reach this state. That is caught by the
     * signed head FILE below, which still records the real length. The residual
     * gap - a total wipe on a system where the head file was never written - is
     * real, and is stated in ENCRYPTION.md rather than papered over. */
    const isUnwrittenGenesis =
      dbHeadSeq === 0 &&
      actualSeq === 0 &&
      dbHead.last_entry_hash === cryptoModule.AUDIT_GENESIS_HASH &&
      (dbHead.head_mac === '' || dbHead.head_mac === null);

    if (!isUnwrittenGenesis && Number.isSafeInteger(dbHeadSeq) && dbHeadSeq >= 0) {
      if (
        !cryptoModule.macMatches(
          dbHead.head_mac,
          cryptoModule.signAuditHead(keys, dbHeadSeq, dbHead.last_entry_hash)
        )
      ) {
        problems.push({
          seq: dbHeadSeq,
          kind: 'head-mac',
          detail:
            'The head row\'s MAC does not verify - last_seq or last_entry_hash was edited ' +
            'by someone without the key.',
        });
      }

      const checkpointHash = hashAtSeq(dbHeadSeq);
      if (checkpointHash === undefined) {
        problems.push({
          seq: dbHeadSeq,
          kind: 'head-checkpoint-row-missing',
          detail: `The database head references seq ${dbHeadSeq}, but that audit row is absent.`,
        });
      } else if (!cryptoModule.macMatches(dbHead.last_entry_hash, checkpointHash)) {
        problems.push({
          seq: dbHeadSeq,
          kind: 'head-checkpoint-hash',
          detail:
            `The database head's hash does not match the audit row at seq ${dbHeadSeq}.`,
        });
      }
    }
  }

  let fileHead = null;
  let fileHeadInvalid = false;
  if (!limit) {
    try {
      fileHead = await readHeadFile();
    } catch (err) {
      fileHeadInvalid = true;
      problems.push({
        seq: null,
        kind: 'head-file-invalid',
        detail: err.message,
      });
    }

    if (!fileHead && !fileHeadInvalid) {
      problems.push({
        seq: null,
        kind: 'head-file-missing',
        detail:
          `No ${path.relative(config.projectRoot, HEAD_FILE)}. Tail truncation cannot be ` +
          `detected from inside the database alone, so this check is unavailable.`,
        /* A pristine database has never had a checkpoint to lose. Once any entry
         * exists, absence is a fatal loss of the only tail-truncation witness. */
        ...(actualSeq === 0 ? { severity: 'warning' } : {}),
      });
    } else if (fileHead) {
      const fileMacInvalid =
        !cryptoModule.macMatches(
          fileHead.head_mac,
          cryptoModule.signAuditHead(keys, fileHead.seq, fileHead.entry_hash)
        );
      if (fileMacInvalid) {
        problems.push({
          seq: fileHead.seq,
          kind: 'head-file-forged',
          detail:
            'The head file\'s MAC does not verify. It was edited by someone without the key - ' +
            'which is exactly what concealing a tail truncation would require.',
        });
      } else {
        if (fileHead.seq > actualSeq) {
          problems.push({
            seq: actualSeq,
            kind: 'tail-truncated',
            detail:
              `The signed head file records seq ${fileHead.seq}, but the log now ends at ` +
              `${actualSeq}. ${fileHead.seq - actualSeq} entr${
                fileHead.seq - actualSeq === 1 ? 'y has' : 'ies have'
              } been deleted from the end.`,
          });
        } else if (fileHead.seq < actualSeq) {
          problems.push({
            seq: fileHead.seq,
            kind: 'head-file-lag',
            detail:
              `The log ends at seq ${actualSeq}, but the signed external checkpoint only ` +
              `reaches seq ${fileHead.seq}. ${actualSeq - fileHead.seq} committed entr${
                actualSeq - fileHead.seq === 1 ? 'y is' : 'ies are'
              } not externally witnessed.`,
          });
        }

        const checkpointHash = hashAtSeq(fileHead.seq);
        if (checkpointHash === undefined) {
          problems.push({
            seq: fileHead.seq,
            kind: 'head-file-checkpoint-row-missing',
            detail:
              `The signed head file references seq ${fileHead.seq}, but that audit row is absent.`,
          });
        } else if (!cryptoModule.macMatches(fileHead.entry_hash, checkpointHash)) {
          problems.push({
            seq: fileHead.seq,
            kind: 'head-file-checkpoint-hash',
            detail:
              `The signed head file does not match the audit chain at seq ${fileHead.seq}. ` +
              'The database was rolled back or replaced by a different branch.',
          });
        }
      }
    }

    problems.push(...(await reconcileSubmissionReferences(submissionReferences)));
  }

  const fatal = problems.filter((p) => p.severity !== 'warning');

  return {
    ok: fatal.length === 0,
    entries: rows.length,
    problems,
    head: {
      db: dbHead || null,
      file: fileHead,
      actualSeq,
      actualHash,
    },
  };
}

/* ===========================================================================
 * READ (decrypted - local tooling only, never over HTTP)
 * ======================================================================== */

/**
 * Read entries back, decrypted.
 *
 * Used by scripts/audit-show.js. There is deliberately NO HTTP route that calls
 * this - the same reasoning that removed the admin panel applies here, and more
 * strongly: this table records who logged in from which IP address.
 */
async function read(options = {}) {
  const { limit = 50, actor = null, eventType = null } = options;

  const where = [];
  const params = [];

  if (actor) {
    where.push('actor_blind_index = ?');
    params.push(cryptoModule.auditActorBlindIndex(keys, actor));
  }
  if (eventType) {
    where.push('event_type = ?');
    params.push(eventType);
  }

  const rows = await db.query(
    `SELECT seq, occurred_at, event_type, outcome,
            actor_ct, actor_iv, session_id,
            ip_ct, ip_iv, user_agent_ct, user_agent_iv,
            detail_ct, detail_iv, row_mac,
            actor_blind_index, prev_hash, entry_hash
       FROM audit_log
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY seq DESC
      LIMIT ${Number(limit)}`,
    params
  );

  return rows.map((r) => {
    const row = {
      seq: Number(r.seq),
      occurredAt:
        r.occurred_at instanceof Date ? formatDateTime3(r.occurred_at) : String(r.occurred_at),
      eventType: r.event_type,
      outcome: r.outcome,
      actorCt: r.actor_ct,
      actorIv: r.actor_iv,
      actorBlindIndex: r.actor_blind_index,
      sessionId: r.session_id,
      ipCt: r.ip_ct,
      ipIv: r.ip_iv,
      userAgentCt: r.user_agent_ct,
      userAgentIv: r.user_agent_iv,
      detailCt: r.detail_ct,
      detailIv: r.detail_iv,
    };

    /* VERIFY BEFORE DECRYPTING. Same discipline as everywhere else in this
     * project: a row that fails its MAC is reported as untrustworthy rather than
     * quietly decrypted and displayed as fact. */
    const macOk = cryptoModule.macMatches(
      r.row_mac,
      cryptoModule.computeRowMac(keys, canonicalParts(row))
    );

    if (!macOk) {
      return {
        seq: Number(r.seq),
        occurredAt: row.occurredAt,
        eventType: r.event_type,
        outcome: r.outcome,
        actor: null,
        sessionId: r.session_id,
        ip: null,
        userAgent: null,
        detail: null,
        integrity: 'TAMPERED',
        decryptionRefused: true,
      };
    }

    let detail = null;
    if (r.detail_ct) {
      try {
        detail = JSON.parse(cryptoModule.decryptField(keys, r.detail_ct, r.detail_iv));
      } catch {
        detail = { _undecryptable: true };
      }
    }

    return {
      seq: Number(r.seq),
      occurredAt: row.occurredAt,
      eventType: r.event_type,
      outcome: r.outcome,
      actor: r.actor_ct ? cryptoModule.decryptField(keys, r.actor_ct, r.actor_iv) : null,
      sessionId: r.session_id,
      ip: r.ip_ct ? cryptoModule.decryptField(keys, r.ip_ct, r.ip_iv) : null,
      userAgent: r.user_agent_ct
        ? cryptoModule.decryptField(keys, r.user_agent_ct, r.user_agent_iv)
        : null,
      detail,
      integrity: 'ok',
    };
  });
}

module.exports = {
  EVENT,
  OUTCOME,
  append,
  record,
  recordRequired,
  runSerializedWrite,
  fromRequest,
  verifyChain,
  read,
  syncHeadFile,
  readHeadFile,
  formatDateTime3,
  canonicalParts,
  truncateUtf8,
  FIELD_MAX_BYTES,
  HEAD_FILE,
};
