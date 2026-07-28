# CV / Resume Collector

A private CV intake application built with Node.js, Express 5 and MySQL 8. An
authorised operator signs in with a six-digit email code, enters a candidate's
details and uploads a CV.

Personal fields and CV bytes are encrypted before storage. The web application
uses a narrowly restricted MySQL account, security-relevant activity is written
to an encrypted tamper-evident audit chain, and backups are authenticated
encrypted `.cvbak` archives.

There is no admin panel and no web endpoint returns decrypted candidate data.
Decryption is available only through local tools that prompt to unlock the app
vault holding the master key.

## Documentation

| Document | Purpose |
|---|---|
| [ENCRYPTION.md](ENCRYPTION.md) | Cryptographic design, audit chain, backup format and honest threat model |
| [SETUP-EMAIL-LOGIN.md](SETUP-EMAIL-LOGIN.md) | Email-code login, encrypted development fallback and SMTP setup |
| [docs/CV-Collector-Guide.docx](docs/CV-Collector-Guide.docx) | Illustrated setup and operating guide |
| [db/01_schema.sql](db/01_schema.sql) | Candidate and resume schema |
| [db/05_audit_log.sql](db/05_audit_log.sql) | Audit log and signed database head schema |
| [db/03_decrypt_at_db_level.sql](db/03_decrypt_at_db_level.sql) | Optional MySQL-side field decryption examples |

## Security boundaries at a glance

- Runtime application settings and secrets are sealed in the local
  `.env.vault`; elevated MySQL credentials are sealed separately in
  `.env.admin.vault`.
- Both vaults use the same strong password in this confirmed local workflow, but
  they remain separate files and payload types. The web launcher decrypts only
  `.env.vault`; it never decrypts or installs the administrator payload.
- Every configuration-dependent npm command asks for that password locally with
  terminal echo disabled. The password is not accepted through command-line
  arguments or environment variables and is never written to a log or Git.
- Vault creation and replacement also remove inherited Windows ACLs from the
  new encrypted file and grant full control only to the current account and
  SYSTEM. Password encryption remains the confidentiality boundary.
- Plaintext `.env` and `.env.admin` are one-time staging files only. Cutover
  publishes a hard link to each exact source at a fixed pending-delete path,
  flushes that directory entry, removes the original name, compares the captured
  generation again, durably records deletion authorisation, deletes it, verifies
  both vaults again and removes the migration marker. Interrupted sealing and
  cutover are resumable.
- At startup, the server compares `SHOW GRANTS` with an exact allowlist. It
  refuses to listen if the account has a wildcard, role, `GRANT OPTION`, extra
  privilege or missing required privilege.
- The application account cannot `DELETE`, `TRUNCATE`, `DROP`, `ALTER`, `CREATE`,
  grant privileges or read MySQL system accounts.
- Personal fields, original filenames, uploaded file contents, audit actors,
  client IPs, user agents and audit details are encrypted and authenticated.
- Login and accepted submission paths fail closed when their required audit
  record cannot be made durable.
- The server verifies the audit chain and signed heads before accepting traffic.
  On a pristine log no external head exists yet; that specific genesis condition
  is a warning until the first audited event creates it.
- Backups include the four application tables, encrypted uploads and, once the
  chain has an entry, the signed external audit head in one authenticated
  encrypted v2 container.

These controls constrain the running application and a database-only reader.
They do not make a MySQL administrator or operating-system administrator unable
to destroy data. See [Honest threat model](#honest-threat-model).

## Requirements

- Node.js 18 or newer
- MySQL 8
- `mysqldump` on `PATH` is preferred for backup creation; a consistent in-Node
  literal-row fallback is built in when the binary is unavailable

This project defaults to MySQL port `3307`. If your server uses the usual `3306`,
set `DB_PORT` in the one-time `.env` staging file before the initial seal.
After cutover, do not recreate `.env`. Append-only login authorisation has the
dedicated `npm run vault:authorize` updater; other configuration changes require
a future audited reseal workflow.

## Vault migration and startup

The following is the confirmed one-time migration for an installation whose
restricted `cv_app` account, master key and allowlist are already configured.
Plaintext configuration exists only during these staging steps.

1. Install dependencies and create the two staging files:

   ```powershell
   npm install
   Copy-Item .env.example .env
   Copy-Item .env.admin.example .env.admin
   ```

2. Complete `.env` with the already restricted `cv_app` credentials and all
   application settings. Complete `.env.admin` with the MySQL administrator
   pair. Never mix the administrator pair into the app staging file.

3. Preserve the existing `ENCRYPTION_KEY` exactly. Replacing it would make
   existing encrypted fields, files, audit state and backups unreadable.

   `npm run keygen` is only for a genuinely new installation with no encrypted
   data or recovery archives. In that case:

   ```powershell
   npm run keygen
   ```

   Copy the printed `ENCRYPTION_KEY=...` line into the staging `.env`. Store an
   offline recovery copy separately from the vault and backups. Never paste
   either an existing or new key into source control, tickets or chat.

4. Finalize every setting that must survive cutover, including
   `AUTHORIZED_USERS`, SMTP, `SESSION_EPOCH`, `DB_HOST`, `DB_PORT`, `DB_NAME` and
   `UPLOAD_DIR`. Preserve the already-provisioned `AUTHORIZED_USERS` HMACs during
   this migration. A new installation may seal an empty list, which fails closed
   and authorises nobody until step 8 adds its first address. The example files
   are staging templates, not ongoing config files.

5. Seal both staging files. Enter one strong password of at least 16 UTF-8 bytes
   twice; input is hidden. The same confirmed password seals the separate app
   and admin vaults:

   ```powershell
   npm run vault:seal
   ```

   This creates `.env.vault` and `.env.admin.vault`, reopens both, compares their
   values with the plaintext sources and leaves a durable migration marker. It
   does not delete `.env` or `.env.admin` yet. If power is lost after only one
   vault is published, rerun the same command with the same password. If a
   staging value must be corrected before cutover, run
   `npm run vault:seal -- --abort`, edit both staging files, then seal again.
   The marker binds the exact two verified vault ciphertext generations, the
   decoded data-master-key commitment and keyed HMACs of both exact staging
   sources. It contains neither plaintext settings nor an unkeyed password hash.

6. Run the read-only validation while both staging sources still exist:

   ```powershell
   npm run vault:check
   npm run db:app-user
   npm run audit:verify
   ```

   `db:app-user` is always read-only by default: it reads `SHOW GRANTS` and
   changes nothing. On a genuinely new or misgranted installation, first create
   the schema with `npm run db:setup`, then explicitly run
   `npm run db:app-user -- --apply`. Apply mode makes MySQL converge on the
   `cv_app` password already present in the unlocked app vault, resets all roles
   and privileges to the exact allowlist, and login-tests it. It never writes or
   reseals either vault.

   The secure launchers accept only the exact, complete pending-migration state
   so these checks can run. Keep this window read-only; any incomplete or
   inconsistent pending state is refused.

7. Complete the cutover:

   ```powershell
   npm run vault:cutover
   ```

   The command authenticates both vaults, compares each staging source, atomically
   hard-links that exact generation to its fixed pending-delete path, flushes the
   directory entry, removes and flushes the original name, compares the captured
   bytes again, records `delete-authorized` in the durable marker, and only then
   deletes and flushes the pending name. It reopens both vaults after both
   deletions and removes the marker. If interrupted, rerun `vault:cutover`;
   launchers remain fail-closed and never fall back to plaintext.

8. Verify the final state. For a new installation—or to append another
   authorised address—run the audited updater, then start:

   ```powershell
   npm run vault:check
   npm run vault:authorize
   npm start
   ```

   `vault:authorize` works only after cutover and accepts no arguments. It asks
   with terminal echo disabled for the vault password and email, appends only the
   derived opaque HMAC, seals and self-checks a candidate app vault, then locks,
   rechecks the opened generation and publishes by atomic rename. It prints neither input and
   does not open or modify the administrator vault. Skip it if the migrated
   allowlist is already complete.

   Each configuration-dependent invocation prompts for the vault password.
   Ordinary direct launches such as `node src/server.js` fail because they do
   not install the authenticated in-memory vault configuration. Open
   <http://localhost:3000/> after startup. With SMTP blank in development, the
   code appears in the console and in encrypted `logs/login-codes.enc`.

Losing the vault password can make `ENCRYPTION_KEY`, the live data and encrypted
backups unrecoverable. Store the password offline, separately from the local
vault files and recovery archives. Never put it in argv, an environment
variable, a script, a log, Git or chat.

## Exact database permissions

`npm run db:app-user` performs a read-only comparison of `SHOW GRANTS` against
this exact set for `'cv_app'@'localhost'`:

| Scope | Allowed |
|---|---|
| `*.*` | `USAGE` only |
| `cv_collector.candidates` | `SELECT`, `INSERT`, `UPDATE` |
| `cv_collector.resumes` | `SELECT`, `INSERT` |
| `cv_collector.audit_log` | `SELECT`, `INSERT` |
| `cv_collector.audit_chain_head` | `SELECT`, `UPDATE` |
| `cv_collector.v_candidate_submissions` | `SELECT` |

The database name comes from `DB_NAME`; `cv_collector` is the default.

The candidate update permission is intentional: a returning candidate's current
name can be refreshed. Resume rows and audit entries are append-only for the app.
The application can advance the single audit head row, but cannot insert, delete
or recreate it.

No `DELETE` means the app cannot remove rows. No `DROP` means it cannot run
`TRUNCATE TABLE` in MySQL or drop a table/database. No `ALTER`, `CREATE`, `FILE`,
global privilege, role or `GRANT OPTION` is accepted. The server repeats this
exact check at every startup, so accidentally putting an administrator in
`DB_USER` makes startup fail instead of silently widening the blast radius.

`npm run db:app-user -- --apply` is the explicit repair/provisioning path. It
does not invent a new password: it sets MySQL to the `DB_PASSWORD` already sealed
in the app vault, removes every old privilege and assigned role, grants this
table-by-table set, verifies it and proves a fresh `cv_app` login. This avoids a
MySQL/vault password split and is safe to rerun after an interrupted statement.
Changing to a newly generated database password still requires a future
coordinated vault-reseal workflow.

## Login and audit behavior

The login flow uses a one-time six-digit code:

- ten-minute default lifetime;
- five attempts, with the challenge destroyed on the last failure;
- per-address resend cooldown and per-IP request limit;
- code stored only as a keyed HMAC in memory;
- challenge bound to the requesting browser with a signed `httpOnly` cookie;
- authorisation re-checked before session issuance and on every later request;
- identical public response for authorised and unauthorised addresses.

Audit entries encrypt the actor, IP address, user agent and detail object. Event
type, outcome, timestamp and a random session identifier remain visible so the
log can be filtered and grouped without decrypting every row.

Each entry has its own MAC and a keyed chain hash covering the previous entry.
The database head and `logs/audit-head.json` are also MACed. Together they detect
edited rows, missing/reordered entries, sequence gaps and deletion from the end
of the chain.

Required authentication events are persisted before a challenge or session is
returned. A successful submission writes its business rows and audit entry in
the same database transaction, then advances the external signed head before a
normal success response. If required audit persistence is unavailable, the
operation does not claim unaudited success. Logout still clears the browser
cookie even if recording the logout fails.

Useful commands:

```powershell
npm run audit:verify
npm run audit:show
npm run audit:show -- --actor you@example.com --since 2026-07-01 --sessions
```

`audit:show` decrypts personal audit fields, so protect its terminal output.
`audit:verify` is read-only and exits non-zero if verification fails or cannot be
completed.

## Encryption design

There are two encryption layers with different jobs:

- Local configuration vaults use scrypt (`N=2^17`, `r=8`, `p=1`) to derive a
  key from the locally entered password, then AES-256-GCM with a fresh 32-byte
  salt and 12-byte nonce. The rigid versioned envelope authenticates its header,
  purpose, salt, nonce and ciphertext.
- The 32-byte `ENCRYPTION_KEY` inside the app vault remains the master key for
  database fields, uploaded files, audit records and `.cvbak` archives.

The data master key uses HKDF-SHA256 to derive eleven independent 256-bit
subkeys:

1. field and file encryption;
2. candidate email blind index;
3. row and file integrity MAC;
4. content fingerprint;
5. session signing;
6. login allowlist HMAC;
7. one-time-code HMAC;
8. audit actor blind index;
9. audit chain and signed heads;
10. backup encryption;
11. backup authentication.

Candidate fields and files use AES-256-CBC with a fresh random IV, followed by
HMAC-SHA256 (encrypt-then-MAC). CBC is used because MySQL can interoperate with
it for optional local inspection; raw MySQL decryption does not verify the MAC.

The email blind index is a keyed HMAC over a normalized address. It restores
exact lookup and uniqueness without storing the address in plaintext, but it
necessarily leaks equality. File fingerprints are also keyed so a stolen
database cannot be tested against guessed files without the key.

For the full byte formats and rationale, see [ENCRYPTION.md](ENCRYPTION.md).

## Read data locally

```powershell
npm run db:raw
npm run db:show
npm run decrypt-file -- --list
npm run decrypt-file -- <stored-filename>
```

- `db:raw` displays the ciphertext and metadata MySQL stores.
- `db:show` decrypts candidate data and checks integrity locally.
- `decrypt-file` verifies and recovers an encrypted CV locally.

These tools prompt for the vault password, unlock the app vault in memory and
load its `ENCRYPTION_KEY`. Their output may contain personal data.

For occasional MySQL Workbench inspection:

```powershell
npm run key:show
```

This prints the field-encryption subkey for the current vault-held master key,
not a new master key. Treat it as a secret. MySQL query logs and `PROCESSLIST`
can expose a key pasted into SQL, and `AES_DECRYPT()` cannot authenticate the
row.

## Encrypted backup and safe restore

Create a backup:

```powershell
npm run audit:verify
npm run db:backup
# or:
npm run db:backup -- --out D:\secure-backups\cv-collector-2026-07-28.cvbak
```

The writer produces a new `.cvbak` and never overwrites an existing archive. A
v2 archive contains:

- literal-row dumps of `candidates`, `resumes`, `audit_log` and
  `audit_chain_head`;
- every encrypted upload referenced by the database;
- the signed external audit head;
- a strict manifest with counts, sizes and hashes.

The whole compressed container is encrypted with the backup-only AES key and
authenticated with the backup-only HMAC key. Manifest/source metadata is hidden.
The outer magic/version, archive byte length, filesystem timestamps and any
timestamp in the chosen filename remain visible.

Inspect an archive without changing anything:

```powershell
npm run db:restore -- --file backups\name.cvbak
```

This is the default mode. It authenticates, decrypts, parses and validates the
manifest, table rows, row/file MACs, audit chain, heads and upload relationships.
Restore inspection still prompts for the local vault password and unlocks both
the application and administrator vaults; every `db:restore` mode is deliberately
an administrator-scoped operation even when it makes no changes.

Apply a restore only after stopping every process/replica that can write this
database or uploads directory:

```powershell
npm run db:restore -- --file backups\name.cvbak --apply
```

The restore never executes the dump as SQL. It accepts only the expected literal
rows, validates them, and inserts values with prepared statements into the four
known tables. Existing views and procedures remain sourced from `db/*.sql`.
`--force` is additionally required before a different existing upload can be
replaced:

```powershell
npm run db:restore -- --file backups\name.cvbak --apply --force
```

The tool probes the configured loopback HTTP port as a safety check, but it
cannot discover a writer on another port, host or replica. Database replacement
is transactional; the combined database/filesystem publication is not one
cross-system atomic transaction. Files are staged first and the signed head is
published last, and a failed publication is reported for a safe rerun/recovery.

After creating a backup, perform the read-only inspection and a disposable
round-trip test, then copy the archive off-device. Keep the current master key in
a separate security boundary; an archive without its key is intentionally
unrecoverable.

## Key rotation is intentionally disabled

Do not replace `ENCRYPTION_KEY` and do not use an old `--new-key` invocation.

```powershell
npm run key:rotate -- --help
```

Every non-help rotation invocation fails closed before configuration, database
or filesystem modules are loaded. A safe rotation must migrate fields, files,
MACs, fingerprints, audit actors and indexes, the complete audit chain and both
heads, allowlist hashes, pending codes, sessions, the encrypted development log
and backup compatibility as one recoverable offline cutover. The old partial
rotator did not cover that complete set, so it was removed.

## Commands

| Command | Purpose |
|---|---|
| `npm run vault:seal` | Seal or resume `.env` and `.env.admin`; leaves plaintext for validation |
| `npm run vault:seal -- --abort` | Before cutover, remove partial encrypted migration artifacts so corrected staging files can be resealed |
| `npm run vault:check` | Authenticate both vaults read-only without printing values |
| `npm run vault:cutover` | Capture, re-verify and durably delete both staging files; safely resumable |
| `npm run vault:authorize` | After cutover, securely prompt for and append one login authorisation to the app vault |
| `npm start` | Prompt, unlock only the app vault, verify DB/audit state and run |
| `npm run dev` | Prompt and run through the same secure launcher, without auto-restart |
| `npm run keygen` | Generate a new master key for a new installation |
| `npm run key:show` | Prompt, unlock the app vault and print the current field-decryption subkey for MySQL |
| `npm run key:rotate -- --help` | Explain the disabled rotation safety gate |
| `npm run db:setup` | Prompt, unlock both vaults and create/update schema |
| `npm run db:app-user` | Read-only exact-grant verification |
| `npm run db:app-user -- --check` | Verify exact app grants without changes |
| `npm run db:app-user -- --apply` | Explicitly make MySQL match the already-sealed `cv_app` credential and exact grants |
| `npm run db:backup` | Create an encrypted authenticated `.cvbak` |
| `npm run db:restore -- --file <archive>` | Unlock both vaults and validate a backup, read-only |
| `npm run db:restore -- --file <archive> --apply` | Unlock both vaults and restore while server is stopped |
| `npm run audit:verify` | Verify audit rows/chain/heads and reconcile audited submission references |
| `npm run audit:show` | Read decrypted audit entries locally |
| `npm run db:raw` / `npm run db:show` | Compare stored ciphertext with verified plaintext |
| `npm run decrypt-file -- --list` | List encrypted CVs |
| `npm run mail:test` | Send a test message through configured SMTP |

Every command that needs configuration prompts locally with no terminal echo.
Commands such as schema setup, reset and restore request both vaults; the web
server requests only the app vault. Decrypted settings stay in a private
in-memory registry and are not copied into the Node process's `process.env`.

Use the documented npm commands. Direct config-dependent launches with `node`
fail because the vault launcher has not installed that registry. Password values
are never valid command arguments. The vault password is never an environment
setting. One deliberately narrow exception exists for `db:backup`: the database
password is exposed only as `MYSQL_PWD` in the short-lived `mysqldump` child,
whose environment is built from a minimal OS/locale allowlist and does not
inherit unrelated ambient tokens. It is never copied into the parent
`process.env`, argv, a log or a temporary file.

## Tests

Recommended checks:

```powershell
npm run test:vault
npm run test:vault-runtime
npm run test:vault-migration
npm run test:auth
npm run test:backup-format
npm run test:security
npm run test:rotation
npm run test:restore
npm run test:permissions
npm run test:backup-roundtrip -- --file backups\name.cvbak
npm run test:e2e:isolated
```

- The vault suites exercise the envelope, password prompt, atomic
  seal/cutover/update paths, direct-launch refusal and app/admin runtime
  isolation without using the real vault files.
- Auth, format, security, rotation and restore parser suites are non-mutating.
- `test:permissions` probes the live restricted account. Its allowed write
  checks run in a transaction and roll back; forbidden operations must be denied.
- `test:backup-roundtrip` restores into a cryptographically named disposable
  local database and temporary filesystem, compares every row/file/head, verifies
  the audit chain, then removes only those validated disposable targets.
- `test:e2e:isolated` copies the project to a temporary directory and creates a
  random disposable local database and least-privilege account before running
  the HTTP suite plus a 48-request audit-concurrency probe. It excludes the
  project vaults, uploads, logs and backups. In the disposable copy it omits the
  legacy admin-only cascade-delete fixture because that fixture intentionally
  deletes a row referenced by the audit log; production auth/submission coverage
  and final audit reconciliation remain enabled.

The underlying `npm run test:e2e` suite expects an already running server and has
database cleanup behavior. Prefer the isolated wrapper for routine verification.

## Plaintext artifact cleanup

Known legacy plaintext backup artifacts and the former plaintext login-code log
were removed after an encrypted archive passed a full disposable restore. New
backup output is `.cvbak`, and the development login-code disk fallback is
`logs/login-codes.enc`.

The vault cutover captures each one-time plaintext source under a fixed
pending-delete name, compares the captured generation with its authenticated vault,
durably authorizes its deletion, and deletes only that captured file. It then
reopens both vaults before finalizing. Do not recreate plaintext staging files
after cutover. Use `vault:authorize` only for append-only allowlist additions;
other configuration changes require a future audited reseal workflow.

Every safety-relevant link, rename and unlink is followed by a flush of the
project directory before the next marker state can be published. On POSIX this
uses a read-only directory handle. On Windows Node opens the directory `r+`
because `FlushFileBuffers` requires write access; the current user's existing
project-directory permission is sufficient and no administrator privilege is
requested. If the directory cannot be opened or flushed, the command stops and
the migration marker remains blocking.

Here “durable” means that the operating system accepted both the file flush and
the directory-metadata flush in the required order. No application can promise
power-loss survival if a network filesystem, device firmware or volatile storage
cache falsely reports a completed flush. Keep a verified off-device recovery
copy even after a successful local cutover.

Ordinary file deletion is not a promise of secure erasure. SSD wear leveling,
filesystem snapshots, backups, antivirus quarantine and free-space remnants may
retain old bytes. If forensic non-recovery is required, use storage-level
sanitization appropriate to the device and check every external copy.

## Honest threat model

| Attacker/capability | What the design provides | What it cannot provide |
|---|---|---|
| Stolen DB copy or DB read-only user without key | Candidate fields, filenames, CV bytes and audit details remain unreadable; MACs detect changes | Metadata such as IDs, timestamps, types, sizes and equality relationships remains visible |
| Stolen `cv_app` DB password | Exact grants allow only the operations the application needs; no delete, truncate or DDL | The attacker can perform the granted reads/inserts and update candidate rows/audit head |
| MySQL administrator/root without key | Cannot derive plaintext or valid HMACs from database contents alone; external signed head exposes concealed tail deletion | Can delete, truncate, drop or corrupt ciphertext and can destroy the database |
| Copied vault files without password | scrypt plus AES-GCM protects configuration at rest; app/admin payload types cannot be swapped | The files remain offline password-guessing targets; password strength matters |
| Same local user, compromised process, OS administrator or keylogger | Vault files are not plaintext on disk; the web launcher omits the admin payload | Can capture the entered password, read decrypted process memory, unlock both same-password vaults, alter execution or delete files |
| Mailbox or live development-console observer | No additional protection | Can obtain a valid login code |

Encryption cannot stop deletion: `DELETE`, `TRUNCATE` and disk removal do not
need to decrypt a byte. The application account is prevented from performing
those operations. A database administrator is not. For administrator-level
destruction, the design provides detection and recovery: the keyed audit chain,
an external signed checkpoint and a verified encrypted backup.

Those witnesses only help if they are outside the attacker's control. Copy
verified backups and audit-head evidence off-device or to immutable storage, and
store the key separately. A key beside the archive defeats separation; losing
the only key makes the archive unrecoverable.

The password vault is an at-rest control, not Windows-login authentication and
not a boundary against the same logged-in user or an already compromised
machine. The password and decrypted configuration necessarily exist in process
memory while a command runs. The implementation does not claim protection
against keylogging, debugging, code injection or an operating-system
administrator.

## Deployment checklist

Before exposing the application beyond localhost:

- terminate HTTPS and set `NODE_ENV=production`;
- configure SMTP; production refuses the console fallback;
- keep `.env.vault`, `.env.admin.vault`, backups, logs, uploads and decrypted
  output out of source control; plaintext `.env` staging files must not exist
  after cutover;
- move the master key to a managed secret/KMS boundary where practical;
- restrict host and backup access independently;
- schedule `npm run audit:verify` and alert on any non-zero exit;
- make encrypted backups, run read-only and disposable restore tests, then copy
  them off-device or to immutable storage;
- keep the key separate from those backups;
- add malware scanning and a documented retention/deletion policy for CVs;
- test recovery periodically with a disposable target.

## Source map

```text
src/crypto.js                 encryption, HMACs, indexes, key derivation
src/config-source.js          one-time in-memory vault configuration registry
src/auth.js                   OTP and session decisions
src/audit.js                  encrypted audit append, heads and verification
src/db.js                     pool plus startup grant enforcement
src/mailer.js                 SMTP and encrypted development fallback
src/routes/submissions.js     transactional candidate/resume/audit writes
scripts/lib/vault-envelope.js scrypt + AES-GCM configuration envelope
scripts/lib/secret-prompt.js  local hidden password prompt
scripts/vault-seal.js         resumable encrypted staging/seal/abort workflow
scripts/vault-cutover.js      durable resumable plaintext staging-file removal
scripts/vault-check.js        read-only app/admin vault authentication
scripts/vault-authorize.js    locked append-only app-vault authorisation update
scripts/setup-app-user.js     read-only grant check plus explicit converge/apply mode
scripts/db-backup.js          v2 encrypted backup writer
scripts/db-restore.js         validated parameterized restore
scripts/lib/backup-format.js  strict v2 container codec/manifest
db/02_least_privilege_user.sql documented grant reference (not run by hand)
db/05_audit_log.sql           append-only log and chain-head schema
```
