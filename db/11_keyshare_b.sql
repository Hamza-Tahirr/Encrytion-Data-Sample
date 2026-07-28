-- ===========================================================================
--  11 - KEY-SHARE STORE B
--
--  The second of the two independent stores. Structurally identical to store A -
--  see db/10_keyshare_a.sql for the full commentary on every column and why the
--  scheme is built this way.
--
--  Do not run this by hand. Run:   npm run keystore:init
--
--  WHEN THESE MOVE TO DOCKER: this file is the init script for container B.
--  Nothing in it changes. See docker-compose.yml.
-- ===========================================================================


-- ---------------------------------------------------------------------------
--  WHAT MAKES B DIFFERENT FROM A
--
--  Only the contents, never the shape - and that is deliberate. Two stores with
--  identical structure can be swapped onto different hosts, backed up by different
--  tools and restored independently without any code caring which is which.
--
--  The asymmetry lives entirely in what gets written:
--
--      store A row:   AES-256-GCM(master share A)  +  wrapping-key share B
--      store B row:   AES-256-GCM(master share B)  +  wrapping-key share A
--
--  Each store therefore holds a ciphertext together with the WRONG half of the key
--  that would open it. That is the cross, and it is what stops either store from
--  being useful on its own.
--
--  It also means store B is not "the backup" or "the second half" of store A.
--  Neither is primary. Losing either one loses the key completely - there is no
--  degraded mode, by design. Back up both.
-- ---------------------------------------------------------------------------
CREATE DATABASE IF NOT EXISTS `cv_keyshare_b`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE `cv_keyshare_b`;


CREATE TABLE IF NOT EXISTS `key_share` (

  `id`                TINYINT UNSIGNED NOT NULL DEFAULT 1,

  -- 'B' here. Checked at startup so a swapped pair of connections is reported as
  -- exactly that rather than as an authentication failure.
  `label`             VARCHAR(8) NOT NULL,

  `format_version`    TINYINT UNSIGNED NOT NULL DEFAULT 1,

  -- Master share B, sealed with AES-256-GCM under the wrapping key.
  `master_share_ct`   VARBINARY(128) NOT NULL,
  `master_share_iv`   BINARY(12) NOT NULL,
  `master_share_tag`  BINARY(16) NOT NULL,

  -- Wrapping-key share A - the half this store cannot use.
  `kek_share`         BINARY(32) NOT NULL,

  -- Must equal store A's value. A difference means the two stores hold shares of
  -- two different master keys, and startup aborts rather than producing a key that
  -- would fail to decrypt existing data.
  `key_check`         CHAR(64) CHARACTER SET ascii NOT NULL,

  `created_at`        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

  PRIMARY KEY (`id`),
  CONSTRAINT `ck_key_share_b_singleton` CHECK (`id` = 1)

) ENGINE=InnoDB;


SELECT 'Key-share store B ready' AS status;
