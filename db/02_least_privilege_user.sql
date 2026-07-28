-- ===========================================================================
--  02 - THE RESTRICTED ACCOUNT THE WEB APPLICATION LOGS IN AS
--
--  Do not run this file by hand. Run:
--
--      npm run db:app-user -- --apply
--
--  which uses the cv_app password already present in the unlocked app vault,
--  applies everything below, login-tests the account, and reads the privileges
--  back out of MySQL. Plain `npm run db:app-user` remains read-only.
--  This file is the reference - it documents WHAT is granted and WHY.
-- ===========================================================================


-- ---------------------------------------------------------------------------
--  THE POINT
--
--  Whatever the website's database account can do, anyone who compromises the
--  website can do. Through a bug, through compromised unlocked configuration, through a laptop
--  somebody else used.
--
--  So the question is not "is my code safe" - it is "if my code is not safe,
--  how much damage is reachable". That number is decided entirely here.
--
--  Before this file is applied, the site connects as an account holding:
--
--      SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, RELOAD, SHUTDOWN, PROCESS,
--      FILE, REFERENCES, INDEX, ALTER, SHOW DATABASES, SUPER, CREATE TEMPORARY
--      TABLES, LOCK TABLES, EXECUTE, REPLICATION SLAVE, REPLICATION CLIENT,
--      CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, CREATE USER,
--      EVENT, TRIGGER, CREATE TABLESPACE  ON *.*  WITH GRANT OPTION
--
--  Read that list again with an attacker's eyes. DROP DATABASE on any schema on
--  the server. SHUTDOWN to stop MySQL. FILE to read files off the server's disk.
--  CREATE USER to make a back door that survives you changing the password.
--  And ON *.* means none of it is confined to this application's data.
--
--  After setup, the site has only the five exact table/view grants documented
--  below in this one database. That is the whole database blast radius.
-- ---------------------------------------------------------------------------


-- ---------------------------------------------------------------------------
--  WHAT IS DELIBERATELY NOT GRANTED, AND WHAT EACH OMISSION BUYS
--
--    DELETE   - the running server never deletes a row. Not once, anywhere in
--               src/. Verified, not assumed. So granting DELETE would hand an
--               attacker a capability the application itself does not use, which
--               is the definition of unnecessary privilege.
--
--    DROP     - and this is the one that answers "can anyone TRUNCATE my data".
--               In MySQL, TRUNCATE TABLE requires the DROP privilege, NOT DELETE.
--               An account without DROP cannot truncate a table at all. It also
--               cannot drop the database, or any table or index in it.
--
--    ALTER    - the shape of the schema cannot be changed. No column can be
--               added, removed, or retyped - so no VARBINARY column can be
--               quietly converted to VARCHAR, which would silently mangle every
--               piece of ciphertext in it.
--
--    CREATE   - no new tables, and no temporary tables.
--
--    FILE     - cannot read server files with LOAD_FILE(), and cannot write them
--               with SELECT ... INTO OUTFILE. Without this, a SQL injection in
--               the worst case reads this application's data; with it, the same
--               bug reads /etc/passwd or drops a web shell.
--
--    PROCESS  - cannot run SHOW PROCESSLIST, so cannot watch other sessions'
--               queries go past. That matters here specifically: this project
--               supports decrypting inside MySQL, which means somebody's session
--               may legitimately have the AES key in a statement.
--
--    SUPER, SHUTDOWN, RELOAD - cannot change global variables (including turning
--               the general query log ON to capture other people's statements),
--               cannot stop the server, cannot flush privileges.
--
--    CREATE USER, GRANT OPTION - cannot create an account, and cannot give
--               itself anything it was not given here. This is what stops a
--               compromise becoming permanent.
--
--    ON *.*   - every grant below names ONE database, and mostly one table.
--               Nothing outside cv_collector is visible at all.
-- ---------------------------------------------------------------------------


-- USE `cv_collector`;


-- ---------------------------------------------------------------------------
--  STEP 1: the account
--
--  'cv_app'@'localhost' - the host half of the name is HALF OF THE IDENTITY in
--  MySQL. 'localhost' means this account only works from this machine: with the
--  correct password, a login from another computer is still refused. Compare an
--  account created as '%', which means "from anywhere".
--
--  This is a meaningful control on a domain-joined machine, where "anywhere"
--  includes every other host on the corporate network.
--
--  The password is NOT in this file. Explicit --apply reads the existing
--  DB_PASSWORD only from the unlocked app-vault payload and sets MySQL to that
--  value without printing it or rewriting either vault. A password committed to
--  a .sql file is a password in your git history forever.
-- ---------------------------------------------------------------------------
-- CREATE USER IF NOT EXISTS 'cv_app'@'localhost' IDENTIFIED BY '<generated>';


-- ---------------------------------------------------------------------------
--  STEP 2: start from nothing
--
--  REVOKE ALL first, so re-running this is not additive. Without it, a privilege
--  granted during earlier experimenting would survive every later tightening -
--  and you would believe you had locked things down while an old GRANT quietly
--  stayed in force. Tightening security must not depend on remembering what you
--  loosened.
-- ---------------------------------------------------------------------------
-- REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'cv_app'@'localhost';


-- ---------------------------------------------------------------------------
--  STEP 3: grant exactly what the running server does, table by table
--
--  Database-wide grants (ON cv_collector.*) were the previous approach and are
--  replaced here by per-table grants, because the tables genuinely need different
--  things - and one of those differences is the entire point of the audit log.
-- ---------------------------------------------------------------------------

--  candidates: read (does this person exist?), insert (new person),
--  update (a returning candidate's name may have changed).
-- GRANT SELECT, INSERT, UPDATE ON `cv_collector`.`candidates` TO 'cv_app'@'localhost';

--  resumes: read (is this the same CV again?) and insert. NEVER updated - a CV
--  that has been received is a historical fact, and a new version is a new row.
-- GRANT SELECT, INSERT ON `cv_collector`.`resumes` TO 'cv_app'@'localhost';

--  audit_log: SELECT and INSERT ONLY. APPEND-ONLY, and this is the most important
--  line in the file.
--
--  No UPDATE: the application cannot revise history.
--  No DELETE: the application cannot erase it.
--
--  Combined with the keyed hash chain in db/05_audit_log.sql, that gives two
--  independent guarantees rather than one. The chain means tampering by anyone -
--  including a full administrator - cannot be HIDDEN. These grants mean tampering
--  through the application is not POSSIBLE at all: an attacker who owns the web
--  process cannot even attempt to cover their tracks, because the credentials it
--  holds do not permit it. They would have to first obtain an account that can.
-- GRANT SELECT, INSERT ON `cv_collector`.`audit_log` TO 'cv_app'@'localhost';

--  audit_chain_head: SELECT and UPDATE. The one row that must be updated on every
--  append, and locked with SELECT ... FOR UPDATE to serialise appends.
--  No INSERT and no DELETE: there is exactly one head row, forever.
-- GRANT SELECT, UPDATE ON `cv_collector`.`audit_chain_head` TO 'cv_app'@'localhost';

--  The read-only view used by the local reporting tools.
-- GRANT SELECT ON `cv_collector`.`v_candidate_submissions` TO 'cv_app'@'localhost';


-- ---------------------------------------------------------------------------
--  STEP 4: verify by reading it back
--
--  Never trust that a GRANT did what you meant. Ask MySQL.
--  The output should list USAGE ON *.* (which means "no global privileges") plus
--  exactly the five table grants above, and nothing else.
-- ---------------------------------------------------------------------------
-- SHOW GRANTS FOR 'cv_app'@'localhost';


-- ---------------------------------------------------------------------------
--  SWITCHING THE APPLICATION OVER
--
--  The encrypted app-vault payload contains:
--      DB_USER=cv_app
--      DB_PASSWORD=<the provisioned password>
--
--  The separately encrypted admin-vault payload (never loaded by the website):
--      DB_ADMIN_USER=<your own MySQL account>
--      DB_ADMIN_PASSWORD=<its password>
--
--  The tooling that genuinely needs CREATE, ALTER or DELETE - db:setup,
--  db:migrate-encrypt, db:reset, restore and isolated E2E - explicitly unlocks
--  the separate admin-vault scope through scripts/lib/admin-db.js. Everything
--  else, including the server itself, uses the restricted account and never
--  receives the admin password.
--
--  WHAT THIS STILL DOES NOT DO, stated plainly: it does not constrain your own
--  MySQL account, and it does not constrain root. Whoever administers the
--  database can delete the data. Nothing granted or revoked here changes that,
--  and no encryption scheme can either - DELETE never reads row contents, so
--  there is no point in the operation where a key could be demanded.
--
--  What answers that threat is the other two things this project now has: the
--  keyed audit chain, which makes such a deletion impossible to conceal, and
--  npm run db:backup, which makes it possible to undo.
-- ---------------------------------------------------------------------------
