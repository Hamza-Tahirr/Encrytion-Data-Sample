-- ===========================================================================
--  INSPECTION QUERIES  (encrypted schema)
--
--  Open in MySQL Workbench:  File > Open SQL Script
--
--  HOW TO RUN JUST ONE QUERY - the bit nobody tells you:
--    Put your cursor anywhere inside a statement and press  Ctrl+Enter.
--    That runs ONLY that statement.
--
--    The lightning-bolt button, or Ctrl+Shift+Enter, runs the ENTIRE file. Here
--    that is harmless - everything is read-only. In a file containing DELETE it
--    would be a disaster, so build the Ctrl+Enter habit now.
--
--  ------------------------------------------------------------------------
--   THIS FILE DOES NOT DECRYPT ANYTHING.
--
--   The personal data is AES-256 ciphertext, so most queries here show you the
--   STRUCTURE and the unencrypted metadata. To read actual names and emails:
--
--     db/03_decrypt_at_db_level.sql   <- SQL, needs the key pasted in
--     npm run db:show                 <- easier, decrypts through the app
--  ------------------------------------------------------------------------
-- ===========================================================================

USE cv_collector;


-- ---------------------------------------------------------------------------
-- 1. THE FIRST QUERY TO RUN. Am I connected to the right place?
-- ---------------------------------------------------------------------------
SELECT
    VERSION()      AS mysql_version,     -- expect 8.0.46
    @@port         AS port,              -- expect 3307, NOT 3306
    DATABASE()     AS current_database,   -- expect cv_collector
    CURRENT_USER() AS logged_in_as,
    NOW()          AS server_time;


-- ---------------------------------------------------------------------------
-- 2. What is in this database?
-- ---------------------------------------------------------------------------
SHOW TABLES;
-- Expect: candidates, resumes, v_candidate_submissions (the last is a VIEW).


-- ---------------------------------------------------------------------------
-- 3. THE ONE TO RUN FIRST if you want to understand what encryption did.
--
--    Look at the output. Where a name and an email used to be, there are now
--    binary blobs. This is what anyone who steals your database sees.
-- ---------------------------------------------------------------------------
SELECT
    id,
    HEX(first_name_ct)  AS first_name_encrypted,
    HEX(first_name_iv)  AS first_name_iv,
    HEX(email_ct)       AS email_encrypted,
    email_blind_index   AS email_searchable_hmac,
    row_mac             AS tamper_detection_hmac,
    created_at
FROM candidates
ORDER BY id;
--
-- Reading the columns:
--   *_ct              the AES-256-CBC ciphertext. Unreadable without the key.
--   *_iv              the initialisation vector. NOT a secret - it only has to
--                     be unpredictable and never reused. Stored in plain sight,
--                     exactly like every TLS connection does.
--   email_blind_index HMAC-SHA256 of the email. Deterministic, so it can be
--                     indexed and made UNIQUE - which is what keeps the
--                     encrypted email searchable. Keyed, so it cannot be
--                     reversed with a rainbow table.
--   row_mac           HMAC over all of the above. Detects tampering, because
--                     AES-CBC on its own has no integrity protection.


-- ---------------------------------------------------------------------------
-- 4. Prove the same value encrypts differently every time.
--
--    Run this query TWICE and compare. Different output, same input.
--
--    This single fact drives the entire schema design. If ciphertext were
--    stable you could simply index it. Because it is not, you cannot - hence
--    the blind index. Everything else follows.
-- ---------------------------------------------------------------------------
SET block_encryption_mode = 'aes-256-cbc';
SELECT
    HEX(AES_ENCRYPT('hello@example.com', UNHEX(REPEAT('AB',32)), RANDOM_BYTES(16))) AS run_1,
    HEX(AES_ENCRYPT('hello@example.com', UNHEX(REPEAT('AB',32)), RANDOM_BYTES(16))) AS run_2;
-- (a throwaway key - this is a demonstration, not real data)


-- ---------------------------------------------------------------------------
-- 5. The unencrypted metadata, which is still perfectly queryable.
--
--    A deliberate design decision: encrypt what identifies a PERSON, leave what
--    you need to OPERATE on. Encrypting a file size buys no privacy and costs
--    you every statistic on your admin page.
-- ---------------------------------------------------------------------------
SELECT
    id,
    candidate_id,          -- the FOREIGN KEY. Not encrypted, so JOINs still work.
    stored_filename,       -- random bytes WE generated. Reveals nothing.
    file_extension,
    mime_type,
    file_size_bytes      AS original_size,
    encrypted_size_bytes AS size_on_disk,
    encrypted_size_bytes - file_size_bytes AS encryption_overhead,
    uploaded_at
FROM resumes
ORDER BY uploaded_at DESC;
--
-- The overhead is always 55-70 bytes: 6 magic + 16 IV + 32 HMAC = 54 fixed,
-- plus 1-16 bytes of PKCS#7 padding to reach a multiple of the AES block size.


-- ---------------------------------------------------------------------------
-- 6. The JOIN still works exactly as before.
--
--    Worth understanding: encryption did NOT change how tables relate. The join
--    matches on candidate_id, a plain integer. Only READING the protected values
--    changed. Your schema design does not have to accommodate encryption.
-- ---------------------------------------------------------------------------
SELECT
    c.id AS candidate_id,
    c.email_blind_index,
    r.id AS resume_id,
    r.file_extension,
    r.file_size_bytes,
    r.uploaded_at
FROM candidates AS c
JOIN resumes    AS r ON r.candidate_id = c.id
ORDER BY r.uploaded_at DESC;


-- ---------------------------------------------------------------------------
-- 7. Counting and grouping are unaffected.
-- ---------------------------------------------------------------------------
SELECT
    c.id,
    c.email_blind_index,
    COUNT(r.id)        AS cv_count,
    MIN(r.uploaded_at) AS first_upload,
    MAX(r.uploaded_at) AS latest_upload
FROM candidates AS c
LEFT JOIN resumes AS r ON r.candidate_id = c.id
GROUP BY c.id, c.email_blind_index
ORDER BY cv_count DESC;
--
-- LEFT JOIN, not JOIN: keeps a candidate who has zero files. A plain JOIN would
-- hide them and you would never know the record existed.
--
-- Every non-aggregated column must be in GROUP BY - this server runs with
-- ONLY_FULL_GROUP_BY, a strict and good default.


-- ---------------------------------------------------------------------------
-- 8. Who has sent more than one CV?
-- ---------------------------------------------------------------------------
SELECT candidate_id, COUNT(*) AS versions
FROM resumes
GROUP BY candidate_id
HAVING COUNT(*) > 1;
--
-- WHERE filters individual ROWS. HAVING filters GROUPS, after grouping. You
-- cannot put COUNT(*) in a WHERE clause - a very common beginner error, and the
-- reason HAVING exists.


-- ---------------------------------------------------------------------------
-- 9. Statistics by file type.
-- ---------------------------------------------------------------------------
SELECT
    file_extension,
    COUNT(*)                                         AS how_many,
    ROUND(SUM(file_size_bytes) / 1024, 1)            AS plaintext_kb,
    ROUND(SUM(encrypted_size_bytes) / 1024, 1)       AS on_disk_kb,
    SUM(encrypted_size_bytes) - SUM(file_size_bytes) AS overhead_bytes
FROM resumes
GROUP BY file_extension
ORDER BY how_many DESC;


-- ---------------------------------------------------------------------------
-- 10. Today's uploads.
-- ---------------------------------------------------------------------------
SELECT candidate_id, file_extension, file_size_bytes, uploaded_at
FROM resumes
WHERE uploaded_at >= CURDATE()      -- CURDATE() is today at 00:00
ORDER BY uploaded_at DESC;


-- ---------------------------------------------------------------------------
-- 11. Byte-identical CVs sent by DIFFERENT people.
--
--     content_fingerprint is an HMAC of the file's plaintext - keyed, so only
--     someone with the key can compute it, but deterministic, so duplicates
--     still match. A plain SHA-256 would let anyone holding a stolen database
--     and a copy of a document prove who submitted it.
-- ---------------------------------------------------------------------------
SELECT
    content_fingerprint,
    COUNT(*)                            AS copies,
    GROUP_CONCAT(DISTINCT candidate_id) AS candidate_ids
FROM resumes
GROUP BY content_fingerprint
HAVING COUNT(*) > 1;


-- ---------------------------------------------------------------------------
-- 12. THE STRUCTURE. Read this output carefully.
-- ---------------------------------------------------------------------------
DESCRIBE candidates;
DESCRIBE resumes;

-- The full definition including every key and constraint.
SHOW CREATE TABLE candidates;
SHOW CREATE TABLE resumes;

SHOW INDEX FROM candidates;
SHOW INDEX FROM resumes;
--
-- Note in DESCRIBE that every *_ct column is VARBINARY and every *_iv is BINARY,
-- never VARCHAR. That is essential: ciphertext is arbitrary bytes. Put it in a
-- VARCHAR and MySQL tries to validate it as utf8mb4, mangles the invalid
-- sequences, and silently destroys your data. It is the most common mistake when
-- retrofitting encryption onto an existing schema.


-- ---------------------------------------------------------------------------
-- 13. Confirm every encryption column exists and has the right type.
-- ---------------------------------------------------------------------------
SELECT
    TABLE_NAME, COLUMN_NAME, DATA_TYPE,
    CHARACTER_MAXIMUM_LENGTH AS max_bytes, IS_NULLABLE
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = 'cv_collector'
  AND TABLE_NAME IN ('candidates', 'resumes')
  AND (COLUMN_NAME LIKE '%\_ct' OR COLUMN_NAME LIKE '%\_iv'
       OR COLUMN_NAME IN ('email_blind_index','row_mac','content_fingerprint','file_mac'))
ORDER BY TABLE_NAME, COLUMN_NAME;


-- ---------------------------------------------------------------------------
-- 14. Confirm NO plaintext personal-data columns remain.
--
--     Must return an empty result. Anything here means the migration did not
--     finish and personal data is still readable.
-- ---------------------------------------------------------------------------
SELECT TABLE_NAME, COLUMN_NAME
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = 'cv_collector'
  AND TABLE_NAME IN ('candidates','resumes')
  AND COLUMN_NAME IN ('first_name','last_name','email','original_filename','sha256_hash');


-- ---------------------------------------------------------------------------
-- 15. Prove the FOREIGN KEY exists.
-- ---------------------------------------------------------------------------
SELECT
    k.CONSTRAINT_NAME                                              AS constraint_name,
    CONCAT(k.TABLE_NAME, '.', k.COLUMN_NAME)                       AS child_column,
    CONCAT(k.REFERENCED_TABLE_NAME, '.', k.REFERENCED_COLUMN_NAME) AS parent_column,
    r.DELETE_RULE, r.UPDATE_RULE
FROM information_schema.KEY_COLUMN_USAGE AS k
JOIN information_schema.REFERENTIAL_CONSTRAINTS AS r
     ON  r.CONSTRAINT_NAME   = k.CONSTRAINT_NAME
     AND r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA
WHERE k.TABLE_SCHEMA = 'cv_collector'
  AND k.REFERENCED_TABLE_NAME IS NOT NULL;
-- DELETE_RULE should say CASCADE - that is what makes deleting a candidate
-- remove their resume rows automatically.


-- ---------------------------------------------------------------------------
-- 16. Health check: any orphan files?
-- ---------------------------------------------------------------------------
SELECT COUNT(*) AS orphan_resumes
FROM resumes AS r
LEFT JOIN candidates AS c ON c.id = r.candidate_id
WHERE c.id IS NULL;
-- Must always be 0 - and it is 0 because the FOREIGN KEY makes anything else
-- impossible, not because the application code was careful.


-- ---------------------------------------------------------------------------
-- 17. What am I allowed to do?
-- ---------------------------------------------------------------------------
SHOW GRANTS FOR CURRENT_USER();
-- "ALL PRIVILEGES ON *.*" means this account can drop any database on the
-- server. Fine for you doing admin work; not fine for the website.
-- See db/02_least_privilege_user.sql.


-- ===========================================================================
-- 18. EXPERIMENTS - watch the constraints actually fire.
--
--     These are meant to FAIL. Read each error; that is the lesson.
--     Uncomment one at a time (select the lines, press Ctrl+/) and run it.
-- ===========================================================================

-- --- The FOREIGN KEY: no orphans allowed ---------------------------------
-- Expect: ERROR 1452 - Cannot add or update a child row
--
-- INSERT INTO resumes
--   (candidate_id, original_filename_ct, original_filename_iv, stored_filename,
--    file_extension, mime_type, file_size_bytes, encrypted_size_bytes,
--    content_fingerprint, file_mac, row_mac)
-- VALUES
--   (99999, UNHEX('00'), UNHEX(REPEAT('00',16)), 'ghost.pdf', '.pdf',
--    'application/pdf', 500, 554, REPEAT('a',64), REPEAT('b',64), REPEAT('c',64));


-- --- The UNIQUE index on the BLIND INDEX ---------------------------------
-- This is the encrypted equivalent of "duplicate email". Copy an existing
-- blind index value from query 3 and try to insert a second row with it.
-- Expect: ERROR 1062 - Duplicate entry for uq_candidates_email_blind_index
--
-- INSERT INTO candidates
--   (first_name_ct, first_name_iv, last_name_ct, last_name_iv,
--    email_ct, email_iv, email_blind_index, row_mac)
-- SELECT first_name_ct, first_name_iv, last_name_ct, last_name_iv,
--        email_ct, email_iv, email_blind_index, row_mac
--   FROM candidates LIMIT 1;


-- --- NOT NULL: required means required -----------------------------------
-- Expect: ERROR 1364 - Field doesn't have a default value
--
-- INSERT INTO candidates (email_blind_index) VALUES (REPEAT('f',64));


-- --- VARBINARY too small -------------------------------------------------
-- Expect: ERROR 1406 - Data too long for column
-- Encryption makes values LONGER (padding rounds up to 16 bytes), so a column
-- sized for the plaintext will overflow. See the size notes in 01_schema.sql.
--
-- UPDATE candidates SET first_name_ct = UNHEX(REPEAT('AA', 500)) WHERE id = 1;


-- --- TAMPER with a row, then watch the app catch it ----------------------
-- Encryption gives CONFIDENTIALITY. It does not give INTEGRITY - with CBC,
-- flipping a ciphertext bit changes the decrypted output and nothing complains.
-- The row_mac is what closes that gap.
--
-- Run this, then run `npm run db:show` in a terminal. The integrity column for
-- that row will read FAILED, and the admin panel will show
-- [INTEGRITY CHECK FAILED] instead of a name.
--
-- START TRANSACTION;
--   UPDATE candidates
--      SET first_name_ct = UNHEX(CONCAT('FF', SUBSTRING(HEX(first_name_ct), 3)))
--    WHERE id = 1;
--   -- go and run `npm run db:show` now, in another window
-- ROLLBACK;   -- undoes it. Change to COMMIT only if you want to keep the damage.


-- --- ON DELETE CASCADE, safely -------------------------------------------
-- Watch the resume count drop even though you never touch `resumes`.
--
-- START TRANSACTION;
--   SELECT COUNT(*) AS resumes_before FROM resumes;
--   DELETE FROM candidates WHERE id = (SELECT MIN(id) FROM candidates);
--   SELECT COUNT(*) AS resumes_after  FROM resumes;
-- ROLLBACK;   -- undoes everything above. COMMIT would keep it.
--
-- This is the single most useful habit in this file: wrap any risky change in
-- START TRANSACTION, look at the result, then COMMIT or ROLLBACK.


-- ===========================================================================
--  DELETING ROWS BY HAND - two warnings
--
--  1. If you DELETE a candidate here, the resume ROWS cascade away correctly,
--     but the FILES stay in uploads/. Nothing in the database references them
--     any more, so they become orphaned junk - and being encrypted, you cannot
--     even tell what they were. Prefer:
--        the Delete button in the admin panel   (removes rows AND files)
--        npm run db:reset -- --yes              (wipes everything)
--
--  2. You cannot meaningfully INSERT a candidate by hand any more. A valid row
--     needs correctly encrypted ciphertext, a matching blind index and a valid
--     row_mac - none of which you can compute in SQL, because MySQL does not
--     have the blind-index or MAC keys. Use the form, or npm run db:seed.
--
--     That is a genuine consequence of encryption worth knowing about: the
--     application becomes the only thing that can write valid data.
-- ===========================================================================
