-- ===========================================================================
--  05 - THE AUDIT LOG
--
--  Run as the ADMIN account (it needs CREATE), not as the web app's account:
--    mysql -h 127.0.0.1 -P 3307 -u <admin> -p cv_collector < db/05_audit_log.sql
--
--  Or just:  npm run db:setup    (which runs every db/*.sql in order)
-- ===========================================================================


-- ---------------------------------------------------------------------------
--  WHAT THIS TABLE IS FOR, AND THE HARD LIMIT IT WORKS AROUND
--
--  The requirement was: "no user, not even an admin, should be able to see or
--  delete or change anything without the key."
--
--  Two thirds of that is achievable and already done:
--
--    SEE     - every personal field is AES-256 ciphertext. Without the key an
--              admin gets bytes. Done, in candidates and resumes.
--    CHANGE  - every row carries an HMAC bound to its own identity, so an admin
--              can corrupt a row but can never produce a row that VERIFIES.
--              Alteration is therefore detectable, not preventable.
--
--  DELETE cannot be prevented by any cryptography, and it is worth being exact
--  about why rather than hand-waving. DELETE and TRUNCATE do not read row
--  contents - they operate on the storage engine's records directly. There is no
--  step in that operation where a key could be demanded, because no plaintext is
--  ever needed. This is not a gap in this implementation; it is how databases
--  work. Anyone claiming encryption prevents deletion has not thought it through.
--
--  So deletion is addressed by the only three things that actually address it:
--
--    1. LEAST PRIVILEGE - the web app connects as an account with no DELETE, no
--       TRUNCATE (which needs DROP), and no ALTER. See db/02.
--    2. THIS TABLE - a keyed hash chain, so a deletion anywhere in the database
--       cannot be concealed.
--    3. ENCRYPTED BACKUPS - so a deletion can be undone. See npm run db:backup.
--
--  Point 2 is the interesting one. Every submission and every login writes an
--  entry here, and each entry's hash covers the previous entry's hash. So this
--  table is the integrity backstop for the WHOLE database: delete a candidate row
--  and its audit entry remains, pointing at what used to exist. Delete that entry
--  too and the chain breaks at the next entry, which `npm run audit:verify`
--  reports with the exact sequence number.
--
--  The chain is HMAC-keyed, not a plain SHA-256 chain, and that is the whole
--  point. An unkeyed chain can be RECOMPUTED by anyone - delete entries 5 to 10,
--  recompute 11 onwards, and the repaired log verifies perfectly. HMAC means
--  recomputation needs ENCRYPTION_KEY. An admin with every MySQL privilege and no
--  key can destroy this log loudly, but cannot rewrite it quietly.
-- ---------------------------------------------------------------------------


-- 01_schema.sql creates the database and selects it; this file may also be run on
-- its own, so it selects the database itself. Harmless either way.
USE `cv_collector`;


-- ---------------------------------------------------------------------------
--  THE HEAD ROW
--
--  Exactly one row, holding the sequence number and hash of the newest entry.
--
--  It exists for two separate reasons, and both matter:
--
--  1. IT SERIALISES APPENDS. Appending needs to read the current head, compute
--     the next hash from it, and insert - and if two requests do that at the same
--     time, both read the same head and the chain FORKS. Two entries then claim
--     the same predecessor and verification fails on a log nobody tampered with.
--
--     Locking this one row with SELECT ... FOR UPDATE makes appends take their
--     turn. A single-row lock is used rather than locking the newest audit_log row
--     because on an empty table there is no row to lock, and gap-locking behaviour
--     varies by isolation level. One guaranteed row is simple and always correct.
--
--  2. IT MAKES THE LENGTH OF THE LOG A FACT, not an assumption. A hash chain has
--     one blind spot: truncating the TAIL. Delete the last fifty entries and what
--     remains is internally perfect - just shorter, and nothing inside the log
--     says how long it should be. Recording the head separately closes that,
--     and `head_mac` means the head record itself cannot be quietly adjusted to
--     match a shortened log.
--
--  npm run audit:verify checks BOTH: the chain from genesis, and that the chain
--  actually ends where the head (and the copy outside the database, in
--  logs/audit-head.json) says it ends.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_chain_head` (

  -- Always 1. The CHECK constraint makes a second head row impossible, which
  -- matters because two heads would mean two chains and no way to tell which is
  -- authoritative.
  `id`               TINYINT UNSIGNED NOT NULL DEFAULT 1,

  -- Sequence number of the newest entry. 0 means "the log is empty".
  `last_seq`         BIGINT UNSIGNED NOT NULL DEFAULT 0,

  -- entry_hash of the newest entry, or 64 zeros when the log is empty. That
  -- genesis value is a real constant, not a placeholder - see crypto.js.
  `last_entry_hash`  CHAR(64) CHARACTER SET ascii NOT NULL
                       DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',

  -- HMAC over (last_seq, last_entry_hash) with the audit-chain sub-key.
  -- Without this, an admin could edit last_seq down to hide a tail truncation.
  -- With it, that edit produces a head whose MAC does not verify.
  `head_mac`         CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',

  `updated_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
                       ON UPDATE CURRENT_TIMESTAMP(3),

  PRIMARY KEY (`id`),
  CONSTRAINT `ck_audit_head_singleton` CHECK (`id` = 1)

) ENGINE=InnoDB;

-- Seed the single row. INSERT IGNORE so re-running this file is harmless and
-- never resets an existing chain - resetting the head would orphan every entry.
INSERT IGNORE INTO `audit_chain_head` (`id`) VALUES (1);


-- ---------------------------------------------------------------------------
--  THE LOG ITSELF
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_log` (

  -- NOT AUTO_INCREMENT, deliberately.
  --
  -- InnoDB burns auto-increment values on rollback, so an auto-increment column
  -- develops gaps during completely normal operation. That would make gaps
  -- worthless as evidence - you could never tell a rolled-back transaction from a
  -- deleted row.
  --
  -- Here seq comes from audit_chain_head.last_seq + 1, computed while holding the
  -- head lock and inside the same transaction. If the transaction rolls back, the
  -- head rolls back with it and the number is reused. So the sequence is
  -- genuinely contiguous, and A GAP IS EVIDENCE - a second, independent signal
  -- alongside the chain break.
  `seq`               BIGINT UNSIGNED NOT NULL,

  -- Millisecond precision. Two logins in the same second is entirely normal and
  -- second-resolution timestamps make the ordering of such events unrecoverable.
  --
  -- NOT ENCRYPTED, for the same reason as candidates.created_at: you need to sort
  -- and filter by it, and encryption would make that impossible. Stated plainly
  -- as a trade-off rather than buried: an admin can see WHEN activity happened.
  `occurred_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

  -- What happened: 'login.code_requested', 'login.ok', 'submission.created', ...
  --
  -- ALSO NOT ENCRYPTED, and this is the one trade-off worth arguing about. It
  -- means an admin can see that a login occurred, though not whose.
  --
  -- Encrypting it was considered and rejected. A blind index would not help: there
  -- are about a dozen event types, so their frequencies alone identify them -
  -- whichever value appears most often is 'login.code_requested'. That is
  -- classical frequency analysis, and a low-cardinality column cannot survive it.
  -- Encrypting the column without an index would instead make "show me all failed
  -- logins" require decrypting the entire table in the application.
  --
  -- So: the SHAPE of activity is visible, the SUBSTANCE is not. Who did it, from
  -- where, with what data - all encrypted below.
  `event_type`        VARCHAR(40) NOT NULL,

  -- 'ok' | 'denied' | 'failed'. Same reasoning as event_type.
  `outcome`           VARCHAR(16) NOT NULL,

  -- WHO. The email address, encrypted, exactly as in candidates.
  -- NULL for events with no identifiable actor.
  `actor_ct`          VARBINARY(512) NULL,
  `actor_iv`          BINARY(16)     NULL,

  -- Keyed blind index of the actor, so "every event for this person" is one
  -- indexed lookup without decrypting the table. Leaks equality only - the same
  -- accepted trade-off as candidates.email_blind_index.
  `actor_blind_index` CHAR(64) CHARACTER SET ascii NULL,

  -- WHICH SESSION. The `jti` from the signed session cookie: a random 16 hex
  -- characters, unique per login. It lets you group everything one login session
  -- did, and it is not personal data on its own, so it stays plaintext and
  -- indexable.
  `session_id`        CHAR(16) CHARACTER SET ascii NULL,

  -- FROM WHERE. Encrypted, because an IP address IS personal data (GDPR Art. 4
  -- and the CJEU Breyer judgment both treat it as such) and because it is exactly
  -- the field an admin would use to identify someone whose name they cannot read.
  `ip_ct`             VARBINARY(128) NULL,
  `ip_iv`             BINARY(16)     NULL,

  -- Browser/OS string. Encrypted: it is a strong fingerprint, and on its own it
  -- can single out an individual.
  `user_agent_ct`     VARBINARY(1024) NULL,
  `user_agent_iv`     BINARY(16)      NULL,

  -- WHAT, in detail. A small JSON object, encrypted - e.g. which candidate id was
  -- created, how many attempts were left, why a login was denied.
  `detail_ct`         VARBINARY(4096) NULL,
  `detail_iv`         BINARY(16)      NULL,

  -- HMAC over this row's own encrypted bytes, bound to seq. Detects a field being
  -- edited in isolation, the same protection candidates.row_mac gives.
  `row_mac`           CHAR(64) CHARACTER SET ascii NOT NULL,

  -- THE CHAIN. prev_hash is the previous entry's entry_hash (or 64 zeros for the
  -- first entry); entry_hash is HMAC(audit-chain key, prev_hash || this row).
  `prev_hash`         CHAR(64) CHARACTER SET ascii NOT NULL,
  `entry_hash`        CHAR(64) CHARACTER SET ascii NOT NULL,

  PRIMARY KEY (`seq`),

  -- Two identical entry hashes would mean the chain forked. It cannot happen while
  -- appends hold the head lock, so this is a belt-and-braces assertion: if the
  -- locking is ever broken by a future change, an INSERT fails loudly instead of
  -- silently producing a log that cannot be verified.
  UNIQUE KEY `uq_audit_entry_hash` (`entry_hash`),

  KEY `idx_audit_occurred_at` (`occurred_at`),
  KEY `idx_audit_event_type`  (`event_type`, `occurred_at`),
  KEY `idx_audit_actor`       (`actor_blind_index`, `occurred_at`),
  KEY `idx_audit_session`     (`session_id`)

  -- NO FOREIGN KEY to candidates, on purpose. An audit entry must SURVIVE the
  -- deletion of the thing it describes - that is its entire job. ON DELETE
  -- CASCADE here would let one DELETE remove both the row and the evidence, and
  -- even RESTRICT would be wrong: it would block legitimate deletions. The
  -- candidate id lives inside the encrypted detail instead.

) ENGINE=InnoDB;


-- ---------------------------------------------------------------------------
--  VERIFY
-- ---------------------------------------------------------------------------
SELECT 'Audit log ready' AS status;
SELECT `last_seq`, `last_entry_hash` FROM `audit_chain_head` WHERE `id` = 1;
