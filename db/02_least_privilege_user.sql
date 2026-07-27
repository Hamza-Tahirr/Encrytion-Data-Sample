-- ===========================================================================
--  OPTIONAL BUT RECOMMENDED:  a restricted user for the web app
--
--  Run as HamzaTahir (who has CREATE USER + GRANT OPTION rights):
--    mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p < db/02_least_privilege_user.sql
-- ===========================================================================

-- ---------------------------------------------------------------------------
--  WHY BOTHER?
--
--  Right now `HamzaTahir` can do literally anything on this MySQL server:
--  DROP DATABASE, SHUTDOWN, CREATE USER, read every other database. Check for
--  yourself with:   SHOW GRANTS FOR 'HamzaTahir'@'%';
--
--  If your website is ever compromised (a bug, a leaked .env file, a laptop
--  someone else uses), the attacker inherits whatever the website's database
--  user can do. If the website logs in as an all-powerful user, they own the
--  entire server. If it logs in as a user that can only read and write two
--  tables in one database, that is the whole blast radius.
--
--  This is the PRINCIPLE OF LEAST PRIVILEGE: give every account the smallest
--  set of permissions that still lets it do its job. Nothing more.
--
--  Sensible split, and the one this project is built for:
--    * HamzaTahir  -> YOU. For MySQL Workbench, running migrations, poking
--                     around. A human with admin powers.
--    * cv_app      -> THE WEBSITE. Can only SELECT/INSERT/UPDATE/DELETE inside
--                     cv_collector. Cannot DROP a table, cannot see `sakila`,
--                     cannot create users.
-- ---------------------------------------------------------------------------


-- STEP 1: create the account.
--
--   'cv_app'@'localhost'  -> the host part is HALF of the identity in MySQL.
--                            'localhost' means this account only works from
--                            this same machine. Even with the correct
--                            password, a login from another computer is
--                            refused. Compare to your HamzaTahir account,
--                            which is '%' = "from anywhere".
--   IF NOT EXISTS         -> safe to re-run.
--
--   >>> CHANGE THIS PASSWORD before you use it for anything real. <<<
CREATE USER IF NOT EXISTS 'cv_app'@'localhost'
  IDENTIFIED BY 'CHANGE_ME_before_you_use_this';


-- STEP 2: hand out ONLY the four data verbs, and only on our one database.
--
--   SELECT -> read rows          (show submissions on the admin page)
--   INSERT -> create rows        (save a new candidate / resume)
--   UPDATE -> change rows        (refresh a returning candidate's name)
--   DELETE -> remove rows        (delete a submission from the admin page)
--
--   Deliberately NOT granted:
--     DROP / ALTER  -> the app can never destroy or reshape a table, so a SQL
--                      injection bug can't wipe your data.
--     CREATE        -> the app can never add tables.
--     FILE          -> the app can never read files off the server disk.
--     GRANT OPTION  -> the app can never give itself more power.
--
--   `cv_collector`.* means "every table in the cv_collector database". The
--   app gets nothing at all in mysql, sakila, world, or any future database.
GRANT SELECT, INSERT, UPDATE, DELETE
  ON `cv_collector`.*
  TO 'cv_app'@'localhost';


-- STEP 3: apply immediately.
-- (GRANT already takes effect on its own; FLUSH PRIVILEGES is only strictly
--  needed after editing the mysql.* tables by hand. Harmless, and it makes
--  the intent explicit.)
FLUSH PRIVILEGES;


-- STEP 4: verify. Read the output - it should list exactly USAGE plus the
-- four verbs on cv_collector.*, and nothing else.
SELECT 'Restricted app user ready' AS status;
SHOW GRANTS FOR 'cv_app'@'localhost';


-- ---------------------------------------------------------------------------
--  TO SWITCH THE WEBSITE OVER TO THIS USER
--
--  Edit your .env file:
--      DB_USER=cv_app
--      DB_PASSWORD=CHANGE_ME_before_you_use_this
--
--  Restart the server (Ctrl+C, then `npm start`) and everything keeps working.
--  You will now be running the app the way a production system should.
--
--  Note: run db/01_schema.sql as HamzaTahir, not cv_app - creating tables
--  needs CREATE, which cv_app deliberately does not have.
-- ---------------------------------------------------------------------------
