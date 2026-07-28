-- ===========================================================================
--  ONE-LINE DECRYPTION HELPERS
--
--  Install once:
--    mysql -h 127.0.0.1 -P 3307 -u <admin-user> -p < db/04_decrypt_helpers.sql
--
--  Then in Workbench you only ever need ONE line, and you can run it with a
--  plain Ctrl+Enter:
--
--    CALL sp_first_names('<your 64-hex key>');
--
--  Get the key with:  npm run keygen -- --show
-- ===========================================================================
--
--  ###  WHY A STORED PROCEDURE AT ALL?  ###
--
--  Because `block_encryption_mode` is a SESSION variable. You cannot set it
--  inside a SELECT, so decrypting normally takes three statements:
--
--      SET @key = UNHEX('...');                        <- statement 1
--      SET block_encryption_mode = 'aes-256-cbc';      <- statement 2
--      SELECT AES_DECRYPT(...) ...                     <- statement 3
--
--  And if you highlight only the SELECT and press Ctrl+Enter, the first two
--  never ran - so @key is NULL, the mode is MySQL's default aes-128-ecb, and
--  every column comes back NULL. That is the single most common way to get
--  confused by this.
--
--  A procedure body CAN contain the SET. So all three steps collapse into one
--  CALL, and the "did I remember to run the SET lines?" problem disappears.
--
--  ###  WHY THE KEY IS A PARAMETER, NOT HARD-CODED IN HERE  ###
--
--  It would be easy to write the key into the procedure body and then just say
--  `CALL sp_first_names()`. Do not.
--
--  A stored procedure's source is stored INSIDE the database, in
--  mysql.routines - readable by anyone who can run SHOW CREATE PROCEDURE. So
--  the key would end up sitting in the very database it is supposed to protect,
--  and stealing the database would hand over the key with it. That defeats the
--  entire point.
--
--  Passing it as a parameter keeps the key out of the schema. It does still
--  appear in your query history and in SHOW PROCESSLIST while it runs - see
--  the note at the bottom of db/03_decrypt_at_db_level.sql.
-- ===========================================================================

USE cv_collector;

-- DELIMITER changes what the CLIENT treats as "end of statement".
-- Without it, the first `;` inside the procedure body would be read as the end
-- of the CREATE PROCEDURE statement itself, and you get a syntax error.
-- It is a client-side instruction, not SQL - MySQL the server never sees it.
DELIMITER $$

-- ---------------------------------------------------------------------------
-- 1. Just the first names. What you asked for.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS sp_first_names $$

CREATE PROCEDURE sp_first_names(IN p_key_hex CHAR(64))
BEGIN
  -- Without this the mode is aes-128-ecb: 128-bit, and it ignores the IV
  -- entirely, so every result is NULL.
  SET SESSION block_encryption_mode = 'aes-256-cbc';

  SELECT
      id,
      -- CHARACTER SET utf8mb4 matters: the plaintext was UTF-8 encoded before
      -- being encrypted, so it must be decoded as UTF-8 afterwards. Without it,
      -- a name like "محمد" comes back as mojibake.
      CAST(AES_DECRYPT(first_name_ct, UNHEX(p_key_hex), first_name_iv)
           AS CHAR CHARACTER SET utf8mb4) AS first_name
  FROM candidates
  ORDER BY id;
END $$


-- ---------------------------------------------------------------------------
-- 2. The whole candidate record.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS sp_candidates $$

CREATE PROCEDURE sp_candidates(IN p_key_hex CHAR(64))
BEGIN
  SET SESSION block_encryption_mode = 'aes-256-cbc';

  SELECT
      id,
      CAST(AES_DECRYPT(first_name_ct, UNHEX(p_key_hex), first_name_iv)
           AS CHAR CHARACTER SET utf8mb4) AS first_name,
      CAST(AES_DECRYPT(last_name_ct, UNHEX(p_key_hex), last_name_iv)
           AS CHAR CHARACTER SET utf8mb4) AS last_name,
      CAST(AES_DECRYPT(email_ct, UNHEX(p_key_hex), email_iv)
           AS CHAR CHARACTER SET utf8mb4) AS email,
      created_at,
      updated_at
  FROM candidates
  ORDER BY created_at DESC;
END $$


-- ---------------------------------------------------------------------------
-- 3. Everyone, with the CVs they sent.
--
--    Note the JOIN is completely unaffected by encryption - it matches on
--    candidate_id, an ordinary unencrypted integer. Encryption changes how you
--    READ values, not how tables relate to each other.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS sp_submissions $$

CREATE PROCEDURE sp_submissions(IN p_key_hex CHAR(64))
BEGIN
  SET SESSION block_encryption_mode = 'aes-256-cbc';

  SELECT
      c.id AS candidate_id,
      CONCAT(
        CAST(AES_DECRYPT(c.first_name_ct, UNHEX(p_key_hex), c.first_name_iv)
             AS CHAR CHARACTER SET utf8mb4), ' ',
        CAST(AES_DECRYPT(c.last_name_ct, UNHEX(p_key_hex), c.last_name_iv)
             AS CHAR CHARACTER SET utf8mb4)
      ) AS person,
      CAST(AES_DECRYPT(c.email_ct, UNHEX(p_key_hex), c.email_iv)
           AS CHAR CHARACTER SET utf8mb4) AS email,
      r.id AS resume_id,
      CAST(AES_DECRYPT(r.original_filename_ct, UNHEX(p_key_hex), r.original_filename_iv)
           AS CHAR CHARACTER SET utf8mb4) AS cv_file,
      r.file_extension,
      ROUND(r.file_size_bytes / 1024, 1)      AS size_kb,
      ROUND(r.encrypted_size_bytes / 1024, 1) AS on_disk_kb,
      r.uploaded_at
  FROM candidates AS c
  LEFT JOIN resumes AS r ON r.candidate_id = c.id
  ORDER BY r.uploaded_at DESC, c.id;
END $$


-- ---------------------------------------------------------------------------
-- 4. Ciphertext and plaintext side by side.
--
--    The most convincing query in the project: the left column is what someone
--    with a stolen copy of your database sees, the right column is what the key
--    unlocks. Same row, same instant.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS sp_proof $$

CREATE PROCEDURE sp_proof(IN p_key_hex CHAR(64))
BEGIN
  SET SESSION block_encryption_mode = 'aes-256-cbc';

  SELECT
      id,
      HEX(first_name_ct)  AS what_is_stored,
      HEX(first_name_iv)  AS the_iv,
      CAST(AES_DECRYPT(first_name_ct, UNHEX(p_key_hex), first_name_iv)
           AS CHAR CHARACTER SET utf8mb4) AS what_the_key_unlocks,
      LENGTH(first_name_ct) AS ciphertext_bytes
  FROM candidates
  ORDER BY id;
END $$


-- Put the delimiter back, or every statement you type afterwards will need $$.
DELIMITER ;

SELECT 'Helper procedures installed' AS status;
SHOW PROCEDURE STATUS WHERE Db = 'cv_collector';
