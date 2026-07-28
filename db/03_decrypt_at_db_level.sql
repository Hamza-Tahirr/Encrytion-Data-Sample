-- ===========================================================================
--  DECRYPTING AT THE DATABASE LEVEL
--
--  Read the encrypted data using plain SQL, inside MySQL Workbench, with no
--  application involved.
--
--  ------------------------------------------------------------------------
--   BEFORE YOU RUN ANYTHING: get your key
--  ------------------------------------------------------------------------
--
--      npm run keygen -- --show
--
--  That prints 64 hex characters. Paste them into the SET @key line below,
--  replacing PASTE_YOUR_KEY_HERE.
--
--  The key is NOT stored in this file, and must never be. This file lives in the
--  repository; the key does not. Putting it here would be exactly the mistake
--  that encryption exists to prevent.
--
--  NOTE: the key you paste is not the ENCRYPTION_KEY held in .env.vault. It is the
--  field-encryption SUB-KEY derived from it with HKDF. Deliberate: this key can
--  decrypt field values, but cannot compute blind indexes or forge MACs. Least
--  authority for the job.
-- ===========================================================================


-- ===========================================================================
--  ###  THREE THINGS TO UNDERSTAND FIRST  ###
-- ===========================================================================
--
--  1. YOU MUST SET THE BLOCK MODE. MySQL's default is `aes-128-ecb`:
--        - 128-bit, not 256
--        - ECB mode, which ignores the IV entirely
--     Forget the SET and AES_DECRYPT returns NULL, or silently wrong bytes, and
--     you will spend an hour wondering why. This is the single most common
--     mistake with MySQL's AES functions.
--
--         SET block_encryption_mode = 'aes-256-cbc';
--
--     It is a SESSION setting. Every new connection needs it again. Open a new
--     Workbench tab and you must set it once more.
--
--  2. AES_DECRYPT DOES NOT VERIFY THE HMAC. The application checks a MAC on
--     every read to detect tampering; MySQL has no idea the MAC exists. So a
--     result from a query in this file is UNAUTHENTICATED - if someone altered a
--     row, MySQL will happily return the altered plaintext without complaint,
--     whereas the application would refuse it.
--
--     Use these queries to LOOK. Trust the application for anything that
--     matters.
--
--  3. TYPING THE KEY INTO A QUERY EXPOSES IT. It lands in:
--        - the general query log (if enabled)
--        - the slow query log (if the query is slow)
--        - SHOW PROCESSLIST while it runs
--        - MySQL Workbench's own query history on disk
--     On your own machine that is an acceptable trade for convenience. On a
--     shared or audited server, assume anybody with database access can now read
--     your encryption key. Prefer `npm run db:show` for routine work.
--
-- ===========================================================================


USE cv_collector;


-- ---------------------------------------------------------------------------
-- SETUP - run these two lines FIRST, once per connection.
-- ---------------------------------------------------------------------------

-- Paste your key from `npm run keygen -- --show` between the quotes.
-- UNHEX turns the 64 hex characters into the 32 raw bytes AES needs. Passing the
-- hex STRING directly would give MySQL a 64-byte key, which it silently folds
-- down to 32 by XOR - producing a different key, and garbage output.
SET @key = UNHEX('PASTE_YOUR_KEY_HERE');

-- Without this you get AES-128-ECB and wrong results. See note 1 above.
SET block_encryption_mode = 'aes-256-cbc';

-- Sanity check: this must print 32. If it prints 64, you forgot UNHEX.
-- If it prints NULL, the @key line did not run.
SELECT LENGTH(@key) AS key_bytes_should_be_32;


-- ---------------------------------------------------------------------------
-- 1. THE ONE YOU WANT: all candidates, decrypted.
--
--    CAST(... AS CHAR) is required. AES_DECRYPT returns a binary string, and
--    without the cast Workbench shows it as a BLOB placeholder rather than text.
--    Add `CHARACTER SET utf8mb4` and non-English names render correctly too -
--    without it "محمد" comes back as mojibake, because the plaintext was UTF-8
--    encoded before being encrypted.
-- ---------------------------------------------------------------------------
SELECT
    id,
    CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR CHARACTER SET utf8mb4) AS first_name,
    CAST(AES_DECRYPT(last_name_ct,  @key, last_name_iv)  AS CHAR CHARACTER SET utf8mb4) AS last_name,
    CAST(AES_DECRYPT(email_ct,      @key, email_iv)      AS CHAR CHARACTER SET utf8mb4) AS email,
    created_at
FROM candidates
ORDER BY created_at DESC;


-- ---------------------------------------------------------------------------
-- 2. Full name, built in SQL.
--
--    You CAN concatenate - but only AFTER decrypting. CONCAT on the raw
--    ciphertext columns would join two blobs of random bytes and produce
--    nonsense.
-- ---------------------------------------------------------------------------
SELECT
    id,
    CONCAT(
      CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR CHARACTER SET utf8mb4),
      ' ',
      CAST(AES_DECRYPT(last_name_ct,  @key, last_name_iv)  AS CHAR CHARACTER SET utf8mb4)
    ) AS full_name,
    CAST(AES_DECRYPT(email_ct, @key, email_iv) AS CHAR CHARACTER SET utf8mb4) AS email
FROM candidates
ORDER BY id;


-- ---------------------------------------------------------------------------
-- 3. The JOIN, fully decrypted: who sent what.
--
--    Note the join itself is completely unaffected by encryption - it matches on
--    candidate_id, a plain integer. Encryption changes how you READ values, not
--    how tables relate to each other.
-- ---------------------------------------------------------------------------
SELECT
    c.id AS candidate_id,
    CONCAT(
      CAST(AES_DECRYPT(c.first_name_ct, @key, c.first_name_iv) AS CHAR CHARACTER SET utf8mb4),
      ' ',
      CAST(AES_DECRYPT(c.last_name_ct,  @key, c.last_name_iv)  AS CHAR CHARACTER SET utf8mb4)
    ) AS person,
    CAST(AES_DECRYPT(c.email_ct, @key, c.email_iv) AS CHAR CHARACTER SET utf8mb4) AS email,
    r.id AS resume_id,
    CAST(AES_DECRYPT(r.original_filename_ct, @key, r.original_filename_iv)
         AS CHAR CHARACTER SET utf8mb4) AS filename,
    r.file_extension,
    ROUND(r.file_size_bytes / 1024, 1)      AS size_kb,
    ROUND(r.encrypted_size_bytes / 1024, 1) AS on_disk_kb,
    r.uploaded_at
FROM candidates AS c
JOIN resumes    AS r ON r.candidate_id = c.id
ORDER BY r.uploaded_at DESC;


-- ---------------------------------------------------------------------------
-- 4. Search by name or email - decrypt first, THEN filter.
--
--    This works, and it is worth understanding exactly why it is slow.
--
--    The WHERE clause operates on the RESULT of AES_DECRYPT, so MySQL has to
--    decrypt every single row before it can test any of them. No index can help:
--    an index on `email_ct` indexes ciphertext, which has no relationship to the
--    text you are searching for. This is a guaranteed FULL TABLE SCAN plus a
--    decryption per row.
--
--    Fine on a few thousand rows. Painful on a million.
--
--    Query 5 shows the fast alternative for exact matches.
-- ---------------------------------------------------------------------------
SELECT
    id,
    CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR CHARACTER SET utf8mb4) AS first_name,
    CAST(AES_DECRYPT(email_ct,      @key, email_iv)      AS CHAR CHARACTER SET utf8mb4) AS email
FROM candidates
WHERE CAST(AES_DECRYPT(email_ct, @key, email_iv) AS CHAR CHARACTER SET utf8mb4)
        LIKE '%gmail%'
   OR CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR CHARACTER SET utf8mb4)
        LIKE '%Hamza%';


-- ---------------------------------------------------------------------------
-- 5. THE FAST WAY to find one exact email: the blind index.
--
--    The application computes HMAC-SHA256(blind_index_key, lower(trim(email)))
--    and looks it up on the UNIQUE index. One seek, instant at any table size,
--    and the email never appears in the query at all.
--
--    You cannot reproduce that HMAC in plain SQL, and that is by design - MySQL's
--    HMAC support does not extend to what we need, and more importantly the
--    blind-index key is deliberately NOT the key you pasted above. Compromising
--    the field-decryption key should not also let someone build lookup indexes
--    over the whole table.
--
--    So to search by exact email from SQL, get the index value from the app:
--
--        npm run db:show          <- prints the blind index for the first row
--
--    then use it here:
-- ---------------------------------------------------------------------------
-- SET @blind = '1855d8657be7b0d299bd6e916905686f6f3c5e2f5aef6ab46bb8e731e2638733';
--
-- SELECT id,
--        CAST(AES_DECRYPT(email_ct, @key, email_iv) AS CHAR CHARACTER SET utf8mb4) AS email
--   FROM candidates
--  WHERE email_blind_index = @blind;     -- uses uq_candidates_email_blind_index
--
-- Compare the two with EXPLAIN and the difference is stark:
--   EXPLAIN SELECT ... WHERE email_blind_index = @blind;    -> type: const / ref
--   EXPLAIN SELECT ... WHERE AES_DECRYPT(...) LIKE '%x%';   -> type: ALL (full scan)


-- ---------------------------------------------------------------------------
-- 6. Prove that encryption is actually happening.
--
--    Put the raw bytes next to the decrypted text in one result set. This is the
--    most convincing single query in this file: the left column is what an
--    attacker with your database gets, the right column is what the key unlocks.
-- ---------------------------------------------------------------------------
SELECT
    id,
    HEX(email_ct)                     AS what_is_actually_stored,
    HEX(email_iv)                     AS the_iv,
    CAST(AES_DECRYPT(email_ct, @key, email_iv) AS CHAR CHARACTER SET utf8mb4)
                                      AS what_the_key_unlocks,
    LENGTH(email_ct)                  AS ciphertext_bytes
FROM candidates
ORDER BY id;


-- ---------------------------------------------------------------------------
-- 7. Show that the same value encrypts differently every time.
--
--    Run this two or three times. The ciphertext changes on every run, even
--    though the input never does - because AES_ENCRYPT is given a fresh random
--    IV each time by RANDOM_BYTES(16).
--
--    THIS IS WHY the schema needs a blind index. If ciphertext were stable you
--    could just index it. Because it is not, you cannot - and every design
--    decision in db/01_schema.sql follows from that one fact.
-- ---------------------------------------------------------------------------
SELECT
    HEX(AES_ENCRYPT('hamza@example.com', @key, RANDOM_BYTES(16))) AS attempt_1,
    HEX(AES_ENCRYPT('hamza@example.com', @key, RANDOM_BYTES(16))) AS attempt_2,
    HEX(AES_ENCRYPT('hamza@example.com', @key, RANDOM_BYTES(16))) AS attempt_3;


-- ---------------------------------------------------------------------------
-- 8. And show why ECB - MySQL's default - is dangerous.
--
--    Same input, no IV, ECB mode: identical output every time. An attacker
--    reading such a column immediately learns which rows share a value, without
--    decrypting anything. That is the whole reason ECB is unacceptable for
--    anything beyond a single block, and it is what MySQL gives you if you
--    forget the SET at the top of this file.
-- ---------------------------------------------------------------------------
SET block_encryption_mode = 'aes-128-ecb';

SELECT
    HEX(AES_ENCRYPT('hamza@example.com', @key)) AS ecb_attempt_1,
    HEX(AES_ENCRYPT('hamza@example.com', @key)) AS ecb_attempt_2,
    'identical every time - leaks which rows match' AS the_problem;

-- Put it back before running anything else, or every query above breaks.
SET block_encryption_mode = 'aes-256-cbc';


-- ---------------------------------------------------------------------------
-- 9. Statistics still work perfectly.
--
--    Because sizes, counts, extensions and dates were deliberately left
--    unencrypted, everything aggregate-shaped behaves exactly as before. This is
--    the payoff for not blindly encrypting every column: encrypt what identifies
--    a person, leave what you need to operate on.
-- ---------------------------------------------------------------------------
SELECT
    file_extension,
    COUNT(*)                                            AS how_many,
    ROUND(SUM(file_size_bytes) / 1024, 1)               AS plaintext_kb,
    ROUND(SUM(encrypted_size_bytes) / 1024, 1)          AS on_disk_kb,
    SUM(encrypted_size_bytes) - SUM(file_size_bytes)    AS encryption_overhead_bytes
FROM resumes
GROUP BY file_extension
ORDER BY how_many DESC;

SELECT
    COUNT(*)                     AS total_files,
    COUNT(DISTINCT candidate_id) AS distinct_people,
    MIN(uploaded_at)             AS earliest,
    MAX(uploaded_at)             AS latest
FROM resumes;


-- ---------------------------------------------------------------------------
-- 10. What you canNOT do from here, and why it matters.
-- ---------------------------------------------------------------------------
--
--   * DECRYPT A CV FILE. The files are on disk, not in the database, and they
--     use a 6-byte magic header plus a trailing HMAC that MySQL knows nothing
--     about. Use:
--         node scripts/decrypt-file.js <stored_filename> out.pdf
--
--   * VERIFY A ROW'S HMAC. MySQL cannot compute our MAC (it needs a different
--     derived key and a specific length-prefixed input format). So SQL results
--     are unauthenticated. `npm run db:show` shows an integrity column; these
--     queries cannot.
--
--   * COMPUTE A BLIND INDEX. Intentional - see query 5.
--
--   * SORT BY NAME EFFICIENTLY. `ORDER BY AES_DECRYPT(...)` works but decrypts
--     every row first, then sorts. No index can assist.
--
-- ---------------------------------------------------------------------------
--  A CLOSING THOUGHT ON WHAT THIS ACHIEVES
--
--  Being able to decrypt here is genuinely useful: you can inspect, audit and
--  recover data without the application running.
--
--  But be clear about what it does NOT do. Encryption at rest protects the data
--  when it is SITTING somewhere - a stolen backup, a discarded disk, a copied
--  database file, a misconfigured share. It does not protect you from someone
--  who already has a valid MySQL login AND the key, because at that point they
--  are simply a legitimate user.
--
--  Which is why the other controls still carry most of the weight: the
--  least-privilege `cv_app` account, the admin password, and keeping the key out
--  of the repository. Encryption is one layer among several - the one that turns
--  "they stole the database" into "they stole some noise".
-- ---------------------------------------------------------------------------
