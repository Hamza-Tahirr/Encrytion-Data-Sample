-- ===========================================================================
--  10 - KEY-SHARE STORE A
--
--  One of the two independent stores that together hold the AES-256 master key.
--  Neither is useful alone. See src/keystore.js for the scheme and its proof.
--
--  Do not run this by hand. Run:   npm run keystore:init
--  which creates both schemas, generates the shares, and stores them.
--
--  WHEN THESE MOVE TO DOCKER: this file is the init script for container A and
--  db/11_keyshare_b.sql is the init script for container B. Nothing in it changes -
--  that is why the two stores are separate files rather than one. Mount it at
--  /docker-entrypoint-initdb.d/ and MySQL runs it on first boot. See
--  docker-compose.yml.
-- ===========================================================================


-- ---------------------------------------------------------------------------
--  WHY A WHOLE SCHEMA FOR ONE ROW
--
--  Because the boundary being drawn is an ACCESS boundary, not a storage one.
--
--  A schema is the smallest thing MySQL will grant privileges on independently in
--  a way that also survives being moved to another server. The account that reads
--  this share must have no privilege of any kind on the schema holding the other
--  share, and no privilege on the application's own data either. Putting both
--  shares in one schema - or in the application's schema - would mean one set of
--  credentials could fetch both, and the split would be decoration.
--
--  It is also what makes the Docker step a configuration change rather than a
--  rewrite: a schema on its own with its own user is already shaped like a
--  separate server. Only the host and port move.
-- ---------------------------------------------------------------------------
CREATE DATABASE IF NOT EXISTS `cv_keyshare_a`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE `cv_keyshare_a`;


-- ---------------------------------------------------------------------------
--  THE SHARE ROW
--
--  Exactly one row, forever. The CHECK constraint enforces that, because two
--  rows would mean two generations of share and no way to tell which belongs with
--  the row in the other store.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `key_share` (

  `id`                TINYINT UNSIGNED NOT NULL DEFAULT 1,

  -- 'A' here, 'B' in the other store. Read back and checked at startup: if the two
  -- connections return the wrong labels, SHARE_A_* and SHARE_B_* have been pointed
  -- at each other's databases, and saying so is far more useful than the
  -- authentication failure that would otherwise follow.
  `label`             VARCHAR(8) NOT NULL,

  -- So the format can change later without guessing what old rows mean.
  `format_version`    TINYINT UNSIGNED NOT NULL DEFAULT 1,

  -- THE MASTER SHARE, encrypted with AES-256-GCM under the wrapping key.
  --
  -- VARBINARY, never VARCHAR: this is arbitrary bytes, and a text column would have
  -- MySQL try to validate it as utf8mb4 and mangle whatever is not valid. That
  -- mistake would destroy the key rather than merely corrupt a name.
  `master_share_ct`   VARBINARY(128) NOT NULL,

  -- The GCM nonce. 12 bytes, which is the length the mode is specified around.
  `master_share_iv`   BINARY(12) NOT NULL,

  -- The GCM authentication tag. This is what makes a modified share fail loudly
  -- instead of decrypting to garbage that then silently becomes "the key".
  `master_share_tag`  BINARY(16) NOT NULL,

  -- THE CROSSED PIECE, and the reason one store alone is useless.
  --
  -- This is a share of the WRAPPING key - and it is the share belonging to the
  -- OTHER store. So this database holds a ciphertext plus the wrong half of the key
  -- that would open it. Reconstructing the wrapping key needs the half held in
  -- store B; reconstructing the master then needs B's master share as well.
  --
  -- Two independent barriers, not one.
  `kek_share`         BINARY(32) NOT NULL,

  -- HMAC(master key, "cv-collector/key-check/v1").
  --
  -- Both stores carry the same value. At startup the reconstructed key is used to
  -- recompute it, and a mismatch aborts. Without this, a stale share - one store
  -- restored from yesterday's backup and the other not - produces a plausible but
  -- WRONG key, and the application starts happily and writes rows that nothing
  -- will ever read again.
  --
  -- Keyed BY the master key, not a hash OF it: a bare SHA-256 next to the
  -- ciphertext would be a value that confirms a guess.
  `key_check`         CHAR(64) CHARACTER SET ascii NOT NULL,

  `created_at`        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

  PRIMARY KEY (`id`),
  CONSTRAINT `ck_key_share_a_singleton` CHECK (`id` = 1)

) ENGINE=InnoDB;


SELECT 'Key-share store A ready' AS status;
