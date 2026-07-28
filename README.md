# CV / Resume Collector

A private CV intake application built with Node.js, Express 5 and MySQL 8. An
authorised operator signs in with a six-digit email code, enters a candidate's
details and uploads a CV.

Personal fields and CV bytes are encrypted before storage. The web application
uses a narrowly restricted MySQL account, security-relevant activity is written
to an encrypted tamper-evident audit chain, and backups are authenticated
encrypted `.cvbak` archives.

There is no admin panel and no web endpoint returns decrypted candidate data.
Decryption is available only through local tools that require the master key.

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

- `.env` contains only the restricted web account credentials and the
  application settings. The web process never loads elevated MySQL credentials.
- `.env.admin` contains the administrator credentials used only by local CLI
  operations that genuinely need schema, restore, reset or test privileges.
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
change `DB_PORT` in `.env`.

## Quick start

1. Install dependencies and create the two private configuration files:

   ```powershell
   npm install
   Copy-Item .env.example .env
   Copy-Item .env.admin.example .env.admin
   ```

2. Put the MySQL administrator username and password in `.env.admin`. Do not put
   them in `.env`.

3. Generate a new 256-bit master key:

   ```powershell
   npm run keygen
   ```

   Copy the printed `ENCRYPTION_KEY=...` line into `.env`. Store a second copy of
   the key separately from both this machine and the backups. Never paste the key
   into source control, tickets or chat.

4. Review the remaining settings in `.env`, especially `DB_HOST`, `DB_PORT`,
   `DB_NAME` and `UPLOAD_DIR`, then create the schema:

   ```powershell
   npm run db:setup
   ```

5. Create or re-tighten the restricted application account:

   ```powershell
   npm run db:app-user
   npm run db:app-user -- --check
   ```

   The first command generates a random `cv_app` password, applies the exact
   grants, keeps the administrator pair in `.env.admin`, and atomically updates
   `.env`. It never prints either password. The second command is read-only.

6. Generate an allowlist hash:

   ```powershell
   npm run authorize -- you@example.com
   ```

   Put the printed `AUTHORIZED_USERS=...` line in `.env`. That setting contains
   only the HMAC, not the address. The optional `TEST_ALLOWED_EMAIL` convenience
   is different: it is plaintext, so leave it blank in deployed configuration.

7. Verify the new audit state and start the server:

   ```powershell
   npm run audit:verify
   npm start
   ```

   Open <http://localhost:3000/>. In development, if SMTP is blank, the login
   code appears in the server console and is also written to the encrypted file
   `logs/login-codes.enc`.

## Exact database permissions

`npm run db:app-user` removes old privileges and roles before granting this exact
set to `'cv_app'@'localhost'`:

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

The master `ENCRYPTION_KEY` is 32 random bytes. HKDF-SHA256 derives eleven
independent 256-bit subkeys:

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

These tools load `ENCRYPTION_KEY`. Their output may contain personal data.

For occasional MySQL Workbench inspection:

```powershell
npm run keygen -- --show
```

This prints the field-encryption subkey for the current `.env` key, not a new
master key. Treat it as a secret. MySQL query logs and `PROCESSLIST` can expose a
key pasted into SQL, and `AES_DECRYPT()` cannot authenticate the row.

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
| `npm start` | Verify DB grants/audit state and run the server |
| `npm run dev` | Run with Node watch mode |
| `npm run keygen` | Generate a new master key for a new installation |
| `npm run keygen -- --show` | Print the current field-decryption subkey for MySQL |
| `npm run key:rotate -- --help` | Explain the disabled rotation safety gate |
| `npm run authorize -- <email>` | Generate an allowlist HMAC |
| `npm run authorize -- --check <email>` | Check a specific address |
| `npm run db:setup` | Create/update schema using `.env.admin` |
| `npm run db:app-user` | Create/re-tighten `cv_app` and split credentials |
| `npm run db:app-user -- --check` | Verify exact app grants without changes |
| `npm run db:backup` | Create an encrypted authenticated `.cvbak` |
| `npm run db:restore -- --file <archive>` | Validate a backup, read-only |
| `npm run db:restore -- --file <archive> --apply` | Restore while server is stopped |
| `npm run audit:verify` | Verify audit rows/chain/heads and reconcile audited submission references |
| `npm run audit:show` | Read decrypted audit entries locally |
| `npm run db:raw` / `npm run db:show` | Compare stored ciphertext with verified plaintext |
| `npm run decrypt-file -- --list` | List encrypted CVs |
| `npm run mail:test` | Send a test message through configured SMTP |

Commands such as schema setup, reset and restore load elevated credentials only
through the CLI-only helper for `.env.admin`. Code under `src/` does not import
that helper.

## Tests

Recommended checks:

```powershell
npm run test:auth
npm run test:backup-format
npm run test:security
npm run test:rotation
npm run test:restore
npm run test:permissions
npm run test:backup-roundtrip -- --file backups\name.cvbak
npm run test:e2e:isolated
```

- Auth, format, security, rotation and restore parser suites are non-mutating.
- `test:permissions` probes the live restricted account. Its allowed write
  checks run in a transaction and roll back; forbidden operations must be denied.
- `test:backup-roundtrip` restores into a cryptographically named disposable
  local database and temporary filesystem, compares every row/file/head, verifies
  the audit chain, then removes only those validated disposable targets.
- `test:e2e:isolated` copies the project to a temporary directory and creates a
  random disposable local database and least-privilege account before running
  the HTTP suite plus a 48-request audit-concurrency probe. It excludes the real
  `.env`, uploads, logs and backups. In the disposable copy it omits the legacy
  admin-only cascade-delete fixture because that fixture intentionally deletes
  a row referenced by the audit log; production auth/submission coverage and
  final audit reconciliation remain enabled.

The underlying `npm run test:e2e` suite expects an already running server and has
database cleanup behavior. Prefer the isolated wrapper for routine verification.

## Plaintext artifact cleanup

Known legacy plaintext backup artifacts and the former plaintext login-code log
were removed after an encrypted archive passed a full disposable restore. New
backup output is `.cvbak`, and the development login-code disk fallback is
`logs/login-codes.enc`.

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
| Filesystem/application host or key holder | This is the trusted decryption boundary | Can read `.env`, decrypt personal data and backups, and forge cryptographic records; an OS administrator can also delete files |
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

## Deployment checklist

Before exposing the application beyond localhost:

- terminate HTTPS and set `NODE_ENV=production`;
- configure SMTP; production refuses the console fallback;
- keep `.env`, `.env.admin`, backups, logs, uploads and decrypted output out of
  source control;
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
src/auth.js                   OTP and session decisions
src/audit.js                  encrypted audit append, heads and verification
src/db.js                     pool plus startup grant enforcement
src/mailer.js                 SMTP and encrypted development fallback
src/routes/submissions.js     transactional candidate/resume/audit writes
scripts/setup-app-user.js     exact grant provisioning and credential split
scripts/db-backup.js          v2 encrypted backup writer
scripts/db-restore.js         validated parameterized restore
scripts/lib/backup-format.js  strict v2 container codec/manifest
db/02_least_privilege_user.sql documented grant reference (not run by hand)
db/05_audit_log.sql           append-only log and chain-head schema
```
