-- ===========================================================================
--  CV / RESUME COLLECTOR  --  ENCRYPTED DATABASE SCHEMA
--  MySQL 8.0+
--
--  Run as your own MySQL administrator account, NOT as root:
--    mysql -h 127.0.0.1 -P 3307 -u <admin-user> -p < db/01_schema.sql
--  or simply:
--    npm run db:setup
--
--  Idempotent: running it twice is safe.
-- ===========================================================================
--
--  ###  READ THIS FIRST: HOW ENCRYPTION CHANGES THE DESIGN  ###
--
--  Every piece of personal data the candidate types is stored as AES-256-CBC
--  ciphertext. Opening `candidates` in Workbench shows binary blobs, not names.
--
--  That sounds simple. It is not, and here is the part that catches everybody:
--
--  ------------------------------------------------------------------------
--   ENCRYPTING A COLUMN DESTROYS YOUR ABILITY TO SEARCH IT OR CONSTRAIN IT
--  ------------------------------------------------------------------------
--
--  Proper encryption uses a fresh random IV for every value, so the SAME email
--  address produces COMPLETELY DIFFERENT ciphertext each time it is encrypted.
--  That is not a bug - it is exactly what stops an attacker seeing which rows
--  share a value. But it breaks two things instantly:
--
--    1. UNIQUE (email_ct) no longer prevents duplicates. Two rows for the same
--       person hold different bytes, so the index sees two different values and
--       happily stores both.
--
--    2. WHERE email_ct = ? can never match. To build the ciphertext to search
--       for, you would have to know which random IV was used - and you don't.
--
--  Both matter enormously here. The whole "have we seen this person before?"
--  logic depends on looking a candidate up by email and on the database
--  refusing duplicates.
--
--  ------------------------------------------------------------------------
--   THE FIX: A BLIND INDEX
--  ------------------------------------------------------------------------
--
--  Alongside the encrypted value we store a second column:
--
--      email_blind_index = HMAC-SHA256(secret_key, lower(trim(email)))
--
--  It is DETERMINISTIC - the same email always yields the same 64 hex
--  characters. So:
--      * UNIQUE (email_blind_index)      -> duplicates impossible again
--      * WHERE email_blind_index = ?      -> instant, index-backed lookup
--
--  And it is KEYED, which is the crucial difference from a plain SHA-256.
--  There are only so many real email addresses in the world; an attacker with a
--  stolen database could hash a billion of them and match. HMAC mixes in a
--  secret they do not have, so they cannot compute even one candidate hash.
--
--  WHAT IT STILL LEAKS, stated honestly: equality. Someone with the database
--  can tell that two rows share an email without learning what it is. That is
--  the unavoidable price of a searchable encrypted column, and it is the
--  accepted trade-off - the alternative is a column you can never query.
--
--  ------------------------------------------------------------------------
--   WHY AES-256-CBC AND NOT GCM
--  ------------------------------------------------------------------------
--
--  GCM is the better mode - it authenticates the data for you. We cannot use it
--  because MySQL's AES_DECRYPT() supports only ECB and CBC. Since the
--  requirement is to be able to decrypt from SQL, CBC is the only choice that
--  works in both places.
--
--  CBC alone has no integrity protection: someone with write access to the
--  database can flip bits in the ciphertext and silently change what it
--  decrypts to. So each row also carries an HMAC-SHA256 (`row_mac`) computed
--  over its stored bytes. The application verifies it on every read. See
--  src/crypto.js.
--
--  MySQL cannot check that MAC. A raw AES_DECRYPT in Workbench therefore gives
--  you an UNAUTHENTICATED result - fine for a look, not a substitute for
--  reading through the application. See db/03_decrypt_at_db_level.sql.
--
-- ===========================================================================


-- ---------------------------------------------------------------------------
-- STEP 1: the database.
--
--   utf8mb4 still matters even though the sensitive text is now binary: the
--   plaintext is encoded as UTF-8 *before* encryption, so Urdu, Arabic and
--   emoji all survive the round trip. The charset also governs the
--   non-encrypted columns.
-- ---------------------------------------------------------------------------
CREATE DATABASE IF NOT EXISTS `cv_collector`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE `cv_collector`;


-- ---------------------------------------------------------------------------
-- STEP 2: `candidates`  --  one row per PERSON, all personal data encrypted.
--
--  COLUMN NAMING CONVENTION, used consistently:
--     _ct  = ciphertext  (VARBINARY - raw encrypted bytes)
--     _iv  = the initialisation vector used for that value (BINARY(16))
--
--  WHY IS THE IV IN ITS OWN COLUMN INSTEAD OF PREPENDED TO THE CIPHERTEXT?
--  Purely so the SQL for decrypting stays readable:
--
--      AES_DECRYPT(email_ct, @key, email_iv)                    -- this
--      AES_DECRYPT(SUBSTRING(email_blob, 17), @key,
--                  SUBSTRING(email_blob, 1, 16))                -- vs this
--
--  Since being able to decrypt from SQL is a requirement, the readable form
--  wins. It costs one extra column per field.
--
--  IS IT SAFE TO STORE THE IV IN PLAIN SIGHT? Yes. An IV is not a secret - it
--  only has to be unpredictable and never reused with the same key. Every TLS
--  connection on the internet transmits its IVs in the clear.
--
--  WHY A SEPARATE IV PER FIELD RATHER THAN ONE PER ROW? Reusing an IV with the
--  same key across different values leaks equality between them: encrypting
--  "Ali" as both first and last name with a shared IV would produce identical
--  ciphertext, revealing that the two fields match. One IV per value removes
--  that.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `candidates` (

  -- The primary key stays a plain, unencrypted number. It has to: other tables
  -- reference it, and it carries no personal information by itself.
  `id`                 INT UNSIGNED NOT NULL AUTO_INCREMENT,

  -- First name. Plaintext limit is 80 characters; in utf8mb4 that is up to 320
  -- bytes, and AES-CBC pads to the next multiple of 16, so 336 bytes worst case.
  -- 400 leaves comfortable headroom.
  --
  -- VARBINARY, not VARCHAR. Ciphertext is arbitrary bytes, not text. Storing it
  -- in a VARCHAR column would make MySQL try to validate and convert it as
  -- utf8mb4 - invalid sequences would be mangled or rejected, and your data
  -- would be silently destroyed. This is the most common mistake when adding
  -- encryption to an existing schema.
  `first_name_ct`      VARBINARY(400) NOT NULL,
  `first_name_iv`      BINARY(16)     NOT NULL,

  `last_name_ct`       VARBINARY(400) NOT NULL,
  `last_name_iv`       BINARY(16)     NOT NULL,

  -- Email: 255 characters of ASCII -> 255 bytes -> 272 after padding. 512 is
  -- generous.
  `email_ct`           VARBINARY(512) NOT NULL,
  `email_iv`           BINARY(16)     NOT NULL,

  -- THE BLIND INDEX. This is what makes the encrypted email usable.
  --
  -- CHARACTER SET ascii is deliberate: the value is always 64 hexadecimal
  -- characters. Under utf8mb4 MySQL reserves 4 bytes per character, making the
  -- index key 256 bytes; as ascii it is 64. A quarter of the size, for a value
  -- that can never contain a non-ASCII character anyway.
  `email_blind_index`  CHAR(64) CHARACTER SET ascii NOT NULL,

  -- HMAC-SHA256 over all the encrypted bytes above plus the blind index.
  -- Detects tampering, and binds the fields to this specific row so an attacker
  -- cannot copy one person's encrypted name onto another person's record.
  `row_mac`            CHAR(64) CHARACTER SET ascii NOT NULL,

  -- Timestamps are NOT encrypted. Deliberate:
  --   * They are needed for sorting ("newest first") and filtering ("today"),
  --     which encryption would make impossible.
  --   * A timestamp on its own is not personal data.
  -- Encrypting everything indiscriminately is how people end up with a database
  -- they cannot query at all. Encrypt what identifies a person; leave what you
  -- need to operate on.
  `created_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                                ON UPDATE CURRENT_TIMESTAMP,

  PRIMARY KEY (`id`),

  -- The uniqueness guarantee, now enforced on the blind index instead of on the
  -- email itself. Functionally identical from the application's point of view:
  -- a second submission with the same address still cannot create a second row.
  UNIQUE KEY `uq_candidates_email_blind_index` (`email_blind_index`),

  KEY `idx_candidates_created_at` (`created_at`)

) ENGINE=InnoDB;


-- ---------------------------------------------------------------------------
-- STEP 3: `resumes`  --  one row per uploaded FILE.
--
--  The file BYTES are encrypted too, on disk, in `uploads/`. Each file is:
--
--      [ 6 bytes magic ][ 16 bytes IV ][ AES-256-CBC ciphertext ][ 32 byte HMAC ]
--
--  Self-contained on purpose: the uploads folder plus the key is enough to
--  recover every CV even if the database is lost. See src/crypto.js.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `resumes` (

  `id`                    INT UNSIGNED NOT NULL AUTO_INCREMENT,

  `candidate_id`          INT UNSIGNED NOT NULL,

  -- The filename the user chose is ENCRYPTED. It is easy to overlook, but a
  -- filename is frequently personal data in its own right: "Hamza_Tahir_CV.pdf"
  -- identifies someone just as well as the name column does. Leaving it in
  -- plaintext would undo much of the point of encrypting the rest.
  `original_filename_ct`  VARBINARY(1100) NOT NULL,
  `original_filename_iv`  BINARY(16)      NOT NULL,

  -- NOT encrypted, and it does not need to be: we generated this name ourselves
  -- from random bytes ("2026-07-26_<32 hex chars>.pdf"). It reveals nothing
  -- about the candidate. Keeping it readable means you can match a database row
  -- to a file on disk while debugging.
  `stored_filename`       VARCHAR(120) NOT NULL,

  -- Also left in plaintext, as a considered decision rather than an oversight:
  --   * There are only three possible values.
  --   * You need to filter and count by them ("how many DOCX?").
  --   * Knowing a CV is a PDF tells an attacker nothing about the person.
  -- Encrypting low-cardinality, non-identifying metadata buys no privacy and
  -- costs you every query that uses it.
  `file_extension`        VARCHAR(10)  NOT NULL,
  `mime_type`             VARCHAR(120) NOT NULL,

  -- The size of the ORIGINAL, decrypted file. Needed to set Content-Length on
  -- download, and it is what a human means by "how big is this CV".
  `file_size_bytes`       INT UNSIGNED NOT NULL,

  -- The size of the encrypted blob actually on disk: 54 bytes of header/MAC
  -- plus padding to the next 16-byte boundary. Kept separately so the disk
  -- usage figures reflect reality rather than the plaintext total.
  `encrypted_size_bytes`  INT UNSIGNED NOT NULL,

  -- KEYED fingerprint of the file's plaintext bytes: HMAC-SHA256, not a bare
  -- SHA-256. Used to detect "this is the exact same CV again".
  --
  -- Why keyed? A plain hash is computable by anyone. Someone with a stolen
  -- database and a copy of a particular document could hash it and prove that a
  -- specific candidate submitted that specific file - a genuine leak, even
  -- though a hash cannot be reversed. HMAC makes the fingerprint useless
  -- without our key while remaining deterministic, so deduplication still works.
  `content_fingerprint`   CHAR(64) CHARACTER SET ascii NOT NULL,

  -- HMAC of the encrypted blob on disk. Also embedded in the file itself; kept
  -- here as well so that swapping one encrypted file for another valid one is
  -- detectable, not just corruption within a single file.
  `file_mac`              CHAR(64) CHARACTER SET ascii NOT NULL,

  `row_mac`               CHAR(64) CHARACTER SET ascii NOT NULL,

  `uploaded_at`           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

  PRIMARY KEY (`id`),

  UNIQUE KEY `uq_resumes_stored_filename` (`stored_filename`),
  KEY `idx_resumes_candidate_id` (`candidate_id`),

  -- Indexed so the duplicate check is a lookup rather than a scan. Scoped with
  -- candidate_id because the question is always "has THIS person sent THIS file
  -- before?", and a composite index answers that in one seek.
  KEY `idx_resumes_fingerprint` (`candidate_id`, `content_fingerprint`),

  KEY `idx_resumes_uploaded_at` (`uploaded_at`),

  CONSTRAINT `fk_resumes_candidate`
    FOREIGN KEY (`candidate_id`) REFERENCES `candidates` (`id`)
    ON DELETE CASCADE
    ON UPDATE CASCADE

) ENGINE=InnoDB;


-- ---------------------------------------------------------------------------
-- STEP 4: the admin listing view.
--
--  NOTE WHAT CHANGED FROM THE UNENCRYPTED VERSION. The old view built a
--  `full_name` with CONCAT(first_name, ' ', last_name). That is now impossible -
--  you cannot usefully concatenate two blobs of ciphertext.
--
--  So the view's job shrinks: it gathers the rows and the counts, and hands the
--  encrypted columns straight through. The application decrypts them after
--  reading. That is the general shape of every encrypted-database design: the
--  database organises, joins and counts; only the application can read.
--
--  It also uses a correlated subquery to pick each candidate's newest resume,
--  rather than the GROUP_CONCAT/SUBSTRING_INDEX trick the plaintext version
--  used. GROUP_CONCAT on binary columns is not safe - the values can contain
--  the separator byte, and it would corrupt the ciphertext.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW `v_candidate_submissions` AS
SELECT
    c.`id`                AS candidate_id,

    -- Passed through encrypted. Only the application can read these.
    c.`first_name_ct`,
    c.`first_name_iv`,
    c.`last_name_ct`,
    c.`last_name_iv`,
    c.`email_ct`,
    c.`email_iv`,
    c.`email_blind_index`,
    c.`row_mac`,

    c.`created_at`        AS first_seen_at,

    -- A scalar subquery: one value per candidate. Uses idx_resumes_candidate_id.
    (SELECT COUNT(*) FROM `resumes` r WHERE r.`candidate_id` = c.`id`)
                          AS resume_count,

    latest.`id`                   AS latest_resume_id,
    latest.`original_filename_ct` AS latest_filename_ct,
    latest.`original_filename_iv` AS latest_filename_iv,
    latest.`file_extension`       AS latest_file_extension,
    latest.`file_size_bytes`      AS latest_file_size_bytes,
    latest.`uploaded_at`          AS latest_upload_at

FROM `candidates` AS c

-- Join to exactly one row: the newest resume for this candidate.
-- LEFT JOIN so a candidate with no resume still appears rather than vanishing.
LEFT JOIN `resumes` AS latest
       ON latest.`id` = (
            SELECT r2.`id`
              FROM `resumes` r2
             WHERE r2.`candidate_id` = c.`id`
             ORDER BY r2.`uploaded_at` DESC, r2.`id` DESC
             LIMIT 1
          );
-- No GROUP BY here at all, which sidesteps ONLY_FULL_GROUP_BY entirely and is
-- easier to read than the aggregate version it replaces.


-- ---------------------------------------------------------------------------
-- STEP 5: prove it worked.
-- ---------------------------------------------------------------------------
SELECT 'Encrypted schema created successfully' AS status;
SHOW TABLES;
