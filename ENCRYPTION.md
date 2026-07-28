# Encryption and integrity design

This document describes what the CV Collector actually implements, what each
control proves, and where the trust boundary ends.

The short version:

- personal data is encrypted before it reaches MySQL or the upload directory;
- every encrypted row/file is authenticated;
- exact-match email lookup uses a keyed blind index;
- the web process uses an exact least-privilege MySQL account;
- login and submission activity is recorded in an encrypted keyed hash chain;
- the database head is witnessed by a signed file outside MySQL;
- backups are authenticated encrypted v2 containers;
- restore validates known data and uses prepared statements instead of executing
  an archive's SQL;
- local application and administrator configuration live in separate
  password-encrypted vaults rather than plaintext env files;
- master-key rotation is deliberately unavailable until it can migrate every
  derived value atomically.

Encryption prevents a database-only reader without the key from learning
plaintext. It does not prevent a database administrator from deleting or
corrupting ciphertext. Detection, recovery and separation are separate controls.

## Local configuration vaults

Runtime configuration is stored in two local files:

```text
.env.vault        application settings, cv_app password, ENCRYPTION_KEY, SMTP
.env.admin.vault  DB_ADMIN_USER and DB_ADMIN_PASSWORD only
```

This user's confirmed local workflow uses the same strong password for both
vaults. They are still cryptographically typed and stored separately: opening an
app envelope as admin, or the reverse, is rejected. More importantly, the web
launcher reads and decrypts only `.env.vault`; administrator values never enter
the web process. An administrator npm command explicitly unlocks both scopes.

Every config-dependent npm invocation prompts locally with terminal echo
disabled. The password is not accepted through argv or environment variables,
is not copied to `process.env`, and must never be stored in scripts, logs, Git or
chat. Direct config-dependent launches such as `node src/server.js` fail because
the authenticated in-memory configuration registry was not installed by the npm
vault launcher.

On Windows, each newly created or replaced encrypted vault file has inheritance
removed and receives full-control entries only for the current account and
SYSTEM. On POSIX, mode `0600` is applied. These permissions reduce accidental
cross-account access; they do not prevent an operating-system administrator from
taking ownership. The password-encrypted envelope is the at-rest confidentiality
control.

### Envelope construction

Version 1 is a rigid binary envelope implemented in
[`scripts/lib/vault-envelope.js`](scripts/lib/vault-envelope.js):

```text
Password KDF      : scrypt, N=2^17, r=8, p=1, maxmem=256 MiB
Initial password  : 16 to 1,024 UTF-8 bytes
Salt              : 32 random bytes per vault
Encryption        : AES-256-GCM
Nonce             : 12 random bytes per vault
Authentication tag: 16 bytes
Plaintext limit   : 128 KiB
Envelope limit    : 256 KiB
```

The version, app/admin purpose, fixed KDF/cipher identifiers and parameters,
lengths, salt and nonce are authenticated as additional data. Unsupported
versions/parameters, wrong purpose, malformed lengths, trailing bytes, a wrong
password and ciphertext/tag changes fail closed. Structural and size checks run
before the intentionally expensive KDF.

The vault password encrypts configuration at rest; it does not replace the
random `ENCRYPTION_KEY`. Changing the vault password would reseal configuration
only and must not silently rotate the key protecting database rows, files, audit
history and backups.

### One-time cutover

`.env` and `.env.admin` are accepted only as one-time plaintext staging files:

1. `npm run vault:seal` validates both allowlisted payloads, asks for one new
   password and confirmation, publishes each vault through no-overwrite atomic
   file creation, reopens them and compares the recovered values. It deliberately
   leaves the staging files. A durable `sealing` state lets the same command
   resume after a marker-only or one-vault interruption. Before deletion starts,
   `npm run vault:seal -- --abort` proves both plaintext sources still exist and
   removes only partial encrypted migration artifacts so corrected staging values
   can be resealed.
   The marker commits to the exact verified app/admin ciphertext generations and
   the decoded data master key. Its exact-source commitments are domain-separated
   HMAC-SHA256 values keyed by that random master key, rather than raw hashes that
   could become an offline oracle for a short administrator password.
2. Run read-only `npm run vault:check`, `npm run db:app-user` and
   `npm run audit:verify`.
3. `npm run vault:cutover` authenticates both vaults, compares each plaintext
   source, atomically hard-links that exact generation to a fixed pending-delete
   path, flushes the directory entry, removes and flushes the original name,
   compares the captured bytes again and records `delete-authorized` durably
   before unlinking and flushing the pending name. It records each completed
   deletion, opens both vaults after both sources are gone, then removes the
   marker. Rerunning resumes any recorded interruption without treating an
   unexplained missing source as success.
4. Run `npm run vault:check` again.

Vault publication, marker replacement, staging and deletion place a directory
flush barrier after every safety-relevant link, rename or unlink. POSIX uses a
read-only project-directory handle. Windows uses Node's `r+` directory handle so
`FlushFileBuffers` has the required write access; the current user's normal
write access to the project directory is sufficient, without elevation. A
failed open or flush aborts the command before the next deletion or marker-state
advance.

“Durable” therefore means that the operating system accepted the file and
directory-metadata flushes in the required order. It cannot guarantee physical
power-loss persistence when a remote filesystem, drive firmware or volatile
hardware cache does not honor a successful flush. Off-device recovery remains
required.

The launchers accept only the exact complete `validation-pending` state so the
documented checks can run. Sealing and partially deleted states are handled only
by their recovery commands; ordinary launch remains blocked and there is no
fallback to plaintext.
After a completed cutover, do not recreate or edit `.env`. Other than the
dedicated append-only authorisation update below, configuration changes require a
future audited reseal workflow.

### Post-cutover login authorisation

`npm run vault:authorize` is the supported way to add the first or another login
address after cutover. It accepts no arguments and prompts with terminal echo
disabled for both the vault password and address, so neither appears in argv or
output. The command opens only `.env.vault`, derives the opaque allowlist HMAC,
and leaves `.env.admin.vault` untouched.

Before publication it seals and reopens the complete candidate app payload. A
private updater lock rejects supported concurrent writers, and a byte-for-byte
identity/content check is repeated immediately before publication. The candidate
is then atomically renamed into place and reread for verification. A malicious
same-user process that ignores the cooperative lock can still race filesystem
operations; that user already controls the executing code. The operation appends
only; removing an address or changing other settings still requires a future
audited reseal workflow. Restart the app to load the new vault generation.

Losing this password can make the vault-held `ENCRYPTION_KEY`, all live encrypted
data and `.cvbak` recovery archives inaccessible. Store the password offline and
separately from both vault files and backups.

## 1. Data classification

### Encrypted

| Data | Storage |
|---|---|
| Candidate first name, last name and email | Per-field AES ciphertext and IV in MySQL |
| Original CV filename | Per-field AES ciphertext and IV in MySQL |
| CV contents | Self-contained authenticated encrypted file in `uploads/` |
| Audit actor/email | Per-field ciphertext plus a purpose-specific blind index |
| Audit client IP, user agent and detail JSON | Per-field ciphertext |
| Development login-code record | Authenticated encrypted frames in `logs/login-codes.enc` |
| Backup database rows, files, manifest and audit head | Authenticated encrypted `.cvbak` container |
| Runtime app/admin configuration | Separate scrypt + AES-256-GCM local vaults |

### Intentionally visible

| Data | Reason |
|---|---|
| Candidate/resume IDs and relationships | Required for joins and referential integrity |
| Random stored filename | Generated by the application; it is not the original name |
| File extension, MIME type and sizes | Required for validation and operation |
| Candidate/resume timestamps | Required for ordering and retention |
| Candidate email blind index | Required for exact lookup and uniqueness |
| Audit time, event type and outcome | Required for chronological/security filtering |
| Audit session ID | Random identifier used to group one session's activity |
| Audit chain hashes and MACs | Verification material, not personal plaintext |

This metadata still reveals shape: record counts, times, file sizes, event
frequency and equality relationships. The outer backup encryption protects that
metadata when an archive leaves the live system.

## 2. Cryptographic construction

The implementation is centralized in [`src/crypto.js`](src/crypto.js) and uses
Node's built-in `node:crypto` API, backed by OpenSSL.

```text
Field/file encryption : AES-256-CBC
IV                    : 16 random bytes, fresh for every encryption
Integrity             : HMAC-SHA256, encrypt-then-MAC
Lookup/fingerprint    : purpose-specific HMAC-SHA256
Key derivation        : HKDF-SHA256
Master key            : exactly 32 random bytes
```

### Why CBC

Authenticated encryption such as AES-GCM would normally be the first choice.
This project keeps an optional requirement to decrypt fields with MySQL's
`AES_DECRYPT()`, and MySQL supports CBC but not GCM for that path.

CBC by itself is malleable. Therefore encryption is never treated as sufficient:
the application computes a separate HMAC and verifies it before accepting
plaintext. This is encrypt-then-MAC.

MySQL-side `AES_DECRYPT()` does not verify the application's HMAC. Raw SQL
decryption is therefore an unauthenticated inspection path; application tools
such as `npm run db:show` are the integrity-aware path.

### Random IVs

Each field and each file encryption gets a new random 16-byte IV. Reusing an IV
with CBC would expose equality and relationships between plaintext blocks.

The IV is stored alongside the ciphertext and is not a secret. Its required
property is uniqueness/unpredictability for each encryption under the same key.
As a result, encrypting the same value twice produces different ciphertext.

### Row and file authentication

The MAC key is independent from the encryption key.

- Candidate MACs bind the encrypted name/email fields to the candidate email
  blind index and row type.
- Resume MACs bind database metadata, the encrypted original filename, the
  content fingerprint and the encrypted-file MAC.
- Encrypted file blobs carry a MAC over their magic/version bytes, IV and
  ciphertext.
- Audit rows carry their own row MAC in addition to their chain hash.

Canonical inputs are length-prefixed before hashing so two differently split
field sequences cannot produce the same byte stream. Comparisons use
timing-safe equality after defensive length/format checks.

## 3. One master key, eleven subkeys

The app vault contains one `ENCRYPTION_KEY`, accepted as 64 hexadecimal
characters or the corresponding 44-character base64 form. It must decode to
exactly 32 bytes; blank, malformed, wrong-length and all-zero keys are rejected.

HKDF-SHA256 derives eleven independent keys with fixed application salt and
distinct purpose labels:

| Subkey | Purpose |
|---|---|
| Field/file encryption | AES encryption of candidate fields, original filenames and CV bytes |
| Blind index | Exact candidate email lookup and uniqueness |
| Integrity MAC | Candidate/resume row MACs and encrypted file MACs |
| Content fingerprint | Keyed duplicate-CV detection |
| Session | Login session and challenge-cookie signatures |
| Allowlist | HMACs of email addresses permitted to sign in |
| OTP | HMACs of pending six-digit codes |
| Audit actor index | Audit actor filtering without linking to candidate indexes |
| Audit chain | Entry links and both signed audit heads |
| Backup encryption | AES encryption of compressed backup containers |
| Backup authentication | Independent HMAC for v2 backup containers |

Key separation limits what exposure of one derived key grants. In particular,
the field-encryption key printed for MySQL cannot compute candidate indexes,
forge row MACs, sign sessions, identify allowlisted accounts or open v2 backups.

The fixed HKDF salt is intentional. The input is already a uniformly random
256-bit key, not a password, and derivation must reproduce the same subkeys on
every restart. The purpose label supplies domain separation.

## 4. Search over encrypted email

Fresh random IVs mean the same email encrypts differently each time. A normal
unique index on ciphertext cannot answer either of these questions:

```sql
WHERE email = ?
UNIQUE(email)
```

The application instead stores:

```text
HMAC-SHA256(blind-index key, normalize(email))
```

Normalization is centralized so case, surrounding whitespace and supported
invisible formatting differences do not create separate identities. The HMAC is
deterministic, so it can be uniquely indexed and queried.

A plain SHA-256 hash would be inadequate because email addresses are guessable.
Someone with a database copy could hash likely addresses and compare them. The
HMAC prevents candidate testing without the secret key.

The unavoidable leakage is equality: a database reader can see when records use
the same index even though the reader cannot recover the address. This design
supports exact match only; substring search and plaintext name sorting require
decryption in application code.

The audit actor index deliberately uses a different subkey. Otherwise a database
reader could directly correlate `audit_log.actor_blind_index` with
`candidates.email_blind_index`.

## 5. Keyed content fingerprints

Duplicate CV detection needs a stable identifier, while encrypted file bytes
change whenever the IV changes. The application stores:

```text
HMAC-SHA256(fingerprint key, plaintext file bytes)
```

This detects an identical upload without storing an unkeyed file hash. An
attacker with a database and a guessed CV cannot verify that guess without the
key.

Like every deterministic index, the fingerprint leaks equality: two matching
fingerprints mean the plaintext file bytes matched.

## 6. Encrypted file format

Each stored CV is self-contained:

```text
[ "CVENC\x01" (6 bytes) ][ IV (16) ][ AES-CBC ciphertext ][ HMAC-SHA256 (32) ]
```

The MAC covers the header, IV and ciphertext and is verified before decryption.
PKCS#7 padding adds one to sixteen bytes, so the total overhead is 55 to 70
bytes.

Upload validation happens on the in-memory plaintext using magic bytes, not the
extension or browser-supplied MIME type. The plaintext is then encrypted before
the final file is written. Uploaded files are not exposed as static HTTP files.

The encrypted blob alone authenticates its bytes. The resume row additionally
binds that file MAC, its random stored name and operational metadata to the
candidate relationship.

## 7. Login cryptography and encrypted development log

The email allowlist stores HMACs, not addresses:

```text
AUTHORIZED_USERS=<64-hex HMAC>[,<another HMAC>...]
```

An empty or malformed list authorises nobody. The list is checked when a code is
requested, again before a session is issued, and on every authenticated request.
After cutover, `npm run vault:authorize` can append an entry without printing or
storing the address.

Pending six-digit codes are stored only as HMACs bound to the normalized email.
Security comes primarily from the lifetime, attempt cap and request limits; a
million-code namespace is not sufficient by itself. A signed challenge cookie
also binds redemption to the browser that requested the code.

With SMTP disabled in development, the live code is printed to the server
console. The disk record is not plaintext: `src/mailer.js` appends length-framed
`CVENC` blobs to `logs/login-codes.enc`. Every record has a fresh IV and HMAC,
and the reader verifies it before returning the email/code record.

This does not make the development fallback suitable for production. Anyone who
can watch the live console can use the code, so `NODE_ENV=production` with no
SMTP is rejected before the HTTP port opens.

The former plaintext `logs/login-codes.log` was removed. See
[Residual deletion concern](#15-residual-deletion-concern) for the secure-erasure
limitation.

## 8. Encrypted tamper-evident audit log

The audit implementation is in [`src/audit.js`](src/audit.js); its tables are in
[`db/05_audit_log.sql`](db/05_audit_log.sql).

### Contents

Encrypted per entry:

- actor/email;
- client IP;
- user agent;
- structured detail JSON.

Visible per entry:

- contiguous sequence;
- local timestamp;
- closed-set event type;
- outcome;
- random session identifier;
- row MAC, previous hash and entry hash.

The event set covers code requests/denials/delivery failures, successful and
failed verification outcomes, logout, accepted/duplicate submissions and probes
for the removed admin surface. Validation and file-signature rejections are not
currently appended as submission audit events.

### Keyed chain

Conceptually:

```text
entry_hash[1] = HMAC(audit-chain key, genesis || canonical entry 1)
entry_hash[n] = HMAC(audit-chain key, entry_hash[n-1] || canonical entry n)
```

Deleting, inserting, reordering or changing an entry breaks the sequence, link,
row MAC or recomputed entry hash. The chain is keyed so a database administrator
without `ENCRYPTION_KEY` cannot edit history and then recompute a passing chain.

An internal chain alone cannot detect deletion from its end: a shorter prefix is
still internally valid. The system therefore signs the final sequence/hash in
two places:

- the `audit_chain_head` database row;
- `logs/audit-head.json`, outside MySQL.

`npm run audit:verify` checks row MACs, sequence continuity, chain links, entry
hashes, the database head MAC, the external head MAC and agreement between the
chain and both heads. On a full verification it also reconciles authenticated
`submission.created` references against candidate/resume rows and encrypted
files.

The external head must be protected and copied outside the same administrative
boundary for strong independent evidence. A filesystem/key holder can replace
both the log and its witness.

### Fail-closed paths

`audit.recordRequired()` commits an audit append and then durably publishes the
external signed head. Required authentication operations await it:

- authorised and unauthorised code requests;
- verification failures, expiry and lockout;
- successful login before the session cookie is returned;
- logout reporting (while the cookie is cleared regardless).

A challenge is cancelled if its request cannot be audited. A session token is
not returned until the successful-login entry and signed checkpoint are durable.
Routes report audit unavailability rather than claiming an unaudited success.

Accepted submissions are stronger at the database boundary: candidate/resume
writes and the audit append share one transaction. If the append fails, the
business rows roll back. After commit, the external head is synchronized before
a normal success response. A post-commit checkpoint failure is reported as such;
the committed file/rows are preserved for reconciliation rather than deleted
blindly.

Some observations that do not grant authority, such as a denied request to a
non-existent admin route, use best-effort recording. They do not turn an already
denied operation into success.

### What the audit chain does not prove

- It does not prevent an administrator from destroying the log or database.
- It cannot identify actions performed outside the application unless another
  event or reconciliation exposes their effects.
- A holder of the master key can compute valid MACs and chain hashes.
- A holder of both database and filesystem control can delete the local log and
  local external head.
- If no first audit entry has ever been written, no external head yet exists;
  verification reports that pristine-genesis condition as a warning.

It provides tamper evidence, not append-only hardware or an independent remote
notary. Exporting signed head evidence and backups to a separately controlled,
immutable destination materially improves the boundary.

## 9. Least-privilege database account

Database encryption and database authorization solve different problems. The
running server connects as `'cv_app'@'localhost'`, while elevated CLI operations
receive the separately decrypted administrator-vault scope through
`scripts/lib/admin-db.js`. The normal web launcher installs only the app scope.

The exact allowed grant set is:

```text
USAGE                                  ON *.*
SELECT, INSERT, UPDATE                 ON <db>.candidates
SELECT, INSERT                         ON <db>.resumes
SELECT, INSERT                         ON <db>.audit_log
SELECT, UPDATE                         ON <db>.audit_chain_head
SELECT                                 ON <db>.v_candidate_submissions
```

There are no roles, wildcard database grants, column grants, `GRANT OPTION` or
other privileges. `npm run db:app-user` is intentionally read-only by default:
it unlocks the required vault scopes, reads `SHOW GRANTS` and compares the result
with the allowlist.

For a new or misgranted installation, `npm run db:app-user -- --apply` is an
explicit convergence operation. It creates the fixed `cv_app@localhost` identity
if absent, sets MySQL to the password already in the unlocked app vault, removes
all privileges and assigned roles, grants only the table allowlist, reads the
result back and proves a fresh app login. It never writes or reseals a vault, so
an interrupted run cannot strand an unknown generated password and is rerunnable.

`src/db.js` performs the same exact grant comparison at startup. This prevents a
misconfigured administrator credential from turning into a silently
overprivileged web server.

Consequences:

- the app cannot `DELETE` any business/audit row;
- MySQL `TRUNCATE TABLE` is denied because the app lacks `DROP`;
- the app cannot drop/create/alter schema objects;
- resume rows and audit entries cannot be updated through the app account;
- the app cannot create users, grant itself authority, read server files or
  inspect MySQL account tables.

The app can legitimately insert submissions/audit entries, update a returning
candidate's name and advance the signed audit head. Least privilege is not
"read-only"; it is the exact authority needed for implemented behavior.

These grants do not restrict a separate MySQL administrator or `root`. Apply mode
can safely make MySQL reuse the password already sealed in `.env.vault`; changing
to a newly generated password still requires a future controlled MySQL-plus-vault
reseal workflow.

## 10. Authenticated encrypted backups

`npm run db:backup` creates a new `.cvbak` and refuses to overwrite an existing
file.

The current writer emits:

```text
outer magic/version : "CVBAK\x02"
outer encryption    : AES-256-CBC with backup subkey and fresh IV
outer authentication: HMAC-SHA256 with independent backup-MAC subkey
inner format        : gzip-compressed strict cvbak-container/2
```

The container includes:

- literal-row output for exactly `candidates`, `resumes`, `audit_log` and
  `audit_chain_head`;
- every encrypted upload and its hashes/sizes;
- `logs/audit-head.json` when an audited chain exists;
- a manifest with exact entry inventory and row counts.

The writer checks the audit chain, encrypted rows/files, one-to-one upload
inventory and head stability so the database, uploads and witness share one
consistent cutoff. The outer seal also protects manifest/source metadata that is
visible in the live database. The outer magic/version, total archive length,
filesystem timestamps and any timestamp in the filename remain observable.

Version 1 archives remain decryptable for recovery, but new archives use version
2 and its purpose-specific backup MAC.

When the external `mysqldump` binary is used, its password is sent only through
that child's `MYSQL_PWD` environment. This avoids argv and prevents a hard kill
from leaving a plaintext option file on disk. The same logged-in user, a debugger
or an OS administrator can inspect that environment while the child is alive,
just as they can inspect the already-unlocked parent process memory. The child
receives only a minimal OS/runtime and locale allowlist plus `MYSQL_PWD`;
unrelated ambient tokens are not inherited, and `--no-defaults` prevents loading
credential option files outside the vault workflow.

### Restore safety

Default restore mode is read-only:

```powershell
npm run db:restore -- --file backups\name.cvbak
```

It verifies the outer MAC before decryption, strictly parses the container and
manifest, accepts only the four known tables, validates literal values and
column mappings, verifies every row/file MAC, verifies the audit chain and heads,
and checks one-to-one resume/file relationships.

Every `db:restore` mode, including this read-only inspection, prompts for the
local password and unlocks both the application and administrator vaults. The
restore tool is intentionally administrator-scoped even when no mutation was
requested.

Apply mode requires an explicit flag and a stopped server:

```powershell
npm run db:restore -- --file backups\name.cvbak --apply
```

The archive's SQL text is never sent to MySQL. Even an authenticated archive may
have been produced by another key holder; executing arbitrary dump SQL would
turn backup-key possession into database-administrator execution. The restore
parser extracts only expected literal rows, normalizes them to the known schema,
then uses prepared `INSERT` statements.

Database replacement is transactional. Files are staged and authenticated before
cutover, and the signed head is published last. An existing different encrypted
upload is not replaced unless the operator also supplies `--force`.

Every writer/replica must be stopped, not only the process on the configured
loopback port that the tool probes. MySQL replacement is transactional, but
MySQL and filesystem publication cannot form one global atomic transaction:
encrypted files are staged, the database commits, files are published one by
one, and the signed head is written last. A publication failure is loud and
rerunnable, but may temporarily leave a committed database with only part of the
file cutover complete.

Schema code, views and procedures are not sourced from the archive. Establish
them from the reviewed files under `db/`.

### Backup operating rule

An archive on the same disk is not disaster recovery. After creation:

1. run the read-only restore validation;
2. run the disposable round-trip test;
3. copy the verified archive off-device or to immutable storage;
4. retain a verified copy of `.env.vault` separately from the archive and store
   its password in a third, offline boundary;
5. periodically restore into a disposable environment.

No master key means no recovery. Losing the vault password may make that master
key just as inaccessible; storing the password beside the vault and archive
defeats the separation.

## 11. Key rotation safety gate

Master-key rotation is intentionally disabled:

```powershell
npm run key:rotate -- --help
```

Any non-help invocation exits with refusal code `2` before configuration,
database and filesystem modules are loaded. Arguments are not echoed, so an old
command containing a key does not print that key.

Changing the master key affects all eleven domains:

- field/file ciphertext;
- candidate blind indexes;
- row/file MACs and content fingerprints;
- session and challenge signatures;
- allowlist and pending-code HMACs;
- audit actor indexes, encrypted audit fields, row MACs, chain hashes and both
  heads;
- encrypted development-code log;
- backup encryption/authentication compatibility.

The previous partial workflow did not cover that complete set and could create a
mixed-key system. Do not manually replace `ENCRYPTION_KEY`. A future supported
rotator must stop the server, take and fully verify a pre-rotation `.cvbak`,
stage every transformation, accept the plaintext allowlist explicitly, rebuild
the full audit chain/heads, invalidate sessions/codes, validate the complete new
state and provide an all-or-nothing rollback.

## 12. Optional database-level decryption

To print the current field-encryption subkey and SQL example:

```powershell
npm run key:show
```

Then, for example:

```sql
SET @key = UNHEX('<derived field key>');
SET block_encryption_mode = 'aes-256-cbc';

SELECT id,
       CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv)
            AS CHAR CHARACTER SET utf8mb4) AS first_name,
       CAST(AES_DECRYPT(email_ct, @key, email_iv)
            AS CHAR CHARACTER SET utf8mb4) AS email
FROM candidates;
```

Important limitations:

- this exposes the field-decryption subkey to the SQL client and potentially
  MySQL logs/process inspection;
- it does not expose the master or other derived subkeys;
- MySQL does not verify the application row MAC;
- a tampered ciphertext may return `NULL` or unauthenticated garbage;
- this key does not open v2 backup archives.

Prefer `npm run db:show` for verified local reading.

## 13. Honest threat model

### Database reader without the key

A copied database, read-only DBA or stolen backup inner dump cannot recover
candidate names, email addresses, original filenames or encrypted audit details.
If encrypted upload files are also copied, they remain unreadable without the
key.

Visible metadata still includes IDs, timestamps, event types/outcomes, file
types/sizes and deterministic equality relationships.

### Restricted app database credentials

Stolen `cv_app` credentials do not grant decryption by themselves and cannot
delete, truncate or change schema. They do grant the exact table reads/inserts
and candidate/head updates listed above. Startup verification protects the real
server from accidentally running with a different set; it does not stop an
attacker from using stolen credentials through another client.

### MySQL administrator/root without the key

A database administrator cannot derive the plaintext or compute valid keyed
MACs from database contents alone. The administrator can still:

- delete rows;
- truncate/drop tables or the database;
- modify ciphertext, indexes, MAC columns and database heads;
- deny service or remove all database evidence.

The keyed audit chain and independently retained external head make alteration
detectable when the attacker lacks the key. A verified backup makes recovery
possible. Neither cryptography nor SQL grants can prevent a true administrator
from destroying the storage it controls.

### Copied vaults without the password

The two vault files do not expose plaintext configuration. Scrypt makes each
password guess deliberately expensive and AES-GCM rejects the wrong password or
changed envelope. The files are still offline password-guessing targets, so a
strong password matters.

Because this confirmed workflow uses the same password for both vaults, anyone
who obtains that password and both files can unlock both. The separation still
prevents the ordinary web process from decrypting or installing the admin
payload; it is not a second password boundary.

### Same user, running process, OS administrator or keylogger

The vaults protect configuration at rest only. The locally entered password and
decrypted application values necessarily exist in process memory while a command
runs. A malicious process under the same user, debugger, injected module,
keylogger or operating-system administrator may capture them, change execution
or delete files.

This is not Windows-login authentication and does not claim protection from an
already compromised machine. Off-device immutable backups, separately retained
audit-head evidence, careful host access and an offline password copy remain
necessary.

### Logged-in operator

The web application intentionally has no admin/read/export/download surface for
candidate data. An authenticated operator can submit a CV through the form, but
no web endpoint returns decrypted stored candidate records.

Local CLI tools with the key can decrypt data. Protect their terminal output and
any recovered file under `decrypted/`.

### Mailbox or console compromise

Control of an authorised mailbox permits use of its emailed code. In
development, anyone watching the server console can use the printed fallback
code. Email-code authentication is only as strong as the mailbox and runtime
console boundary.

## 14. Destruction versus confidentiality

The question "can root be forced to provide the encryption key before deleting?"
has no cryptographic solution. Deletion does not need plaintext:

```text
DELETE / TRUNCATE / DROP / unlink / disk destruction
```

The restricted application account is denied those database operations. A
database or OS administrator cannot be denied control by an application living
inside the same boundary.

The defensible design is:

```text
prevent routine/app deletion
        +
detect privileged tampering
        +
retain independently controlled recovery material
```

Here those controls are exact grants, keyed audit verification with an external
signed head, and authenticated encrypted backups. Their value depends on storing
the head, backups and key in separate boundaries.

## 15. Residual deletion concern

Known legacy plaintext SQL/ZIP backup artifacts and the former plaintext
`logs/login-codes.log` were deleted after an encrypted backup passed a full
disposable restore. Current backups are `.cvbak`, and the disk login fallback is
encrypted.

The one-time vault cutover hard-links each plaintext source to a fixed
pending-delete path, flushes that name, removes and flushes the original name,
compares the captured generation again, durably records deletion authorization,
then unlinks and flushes the pending name. Normal startup refuses
sealing/cutover recovery states rather than reading plaintext.

File deletion does not guarantee that old bytes are forensically unrecoverable,
especially on SSDs with wear leveling. Snapshots, backup agents, antivirus
quarantine, filesystem free space and external copies may retain data. Secure
erasure requires storage-specific sanitization and review of every copy; this
repository cannot prove it.

## 16. Verification commands

```powershell
# Exercise the vault envelope, prompt and atomic seal/cutover safety paths
npm run test:vault
npm run test:vault-runtime
npm run test:vault-migration

# Authenticate both local configuration vaults without printing values
npm run vault:check

# Compare ciphertext and verified plaintext
npm run db:raw
npm run db:show

# Verify the exact restricted account
npm run db:app-user -- --check
npm run test:permissions

# Inspect and verify audit history
npm run audit:show
npm run audit:verify

# Create and authenticate a recovery archive
npm run db:backup
npm run db:restore -- --file backups\name.cvbak
npm run test:backup-roundtrip -- --file backups\name.cvbak

# Non-mutating security regressions
npm run test:auth
npm run test:backup-format
npm run test:security
npm run test:rotation
npm run test:restore

# Full disposable HTTP/DB/filesystem flow
npm run test:e2e:isolated
```

`test:permissions` uses the configured application account and rolls back its
allowed write probes. The backup round-trip and isolated E2E harnesses create
strictly validated random disposable local targets and clean only those targets.

## 17. Code map

| File | Security responsibility |
|---|---|
| [`src/config-source.js`](src/config-source.js) | One-time immutable in-memory configuration registry |
| [`src/crypto.js`](src/crypto.js) | AES, HMAC, HKDF, indexes, sessions, audit/backup primitives |
| [`src/db.js`](src/db.js) | Prepared-query helper, transactions and startup grant allowlist |
| [`src/auth.js`](src/auth.js) | Code issuance/verification, allowlist checks and required auth audit |
| [`src/audit.js`](src/audit.js) | Audit encryption, append, heads, display and verification |
| [`src/mailer.js`](src/mailer.js) | SMTP and encrypted development login-code frames |
| [`src/storage.js`](src/storage.js) | Authenticated encrypted CV storage/recovery |
| [`src/routes/submissions.js`](src/routes/submissions.js) | Transactional candidate/resume/audit creation |
| [`scripts/lib/vault-envelope.js`](scripts/lib/vault-envelope.js) | Versioned scrypt + AES-GCM app/admin vault envelope |
| [`scripts/lib/secret-prompt.js`](scripts/lib/secret-prompt.js) | Hidden local password prompt and confirmation |
| [`scripts/vault-seal.js`](scripts/vault-seal.js) | Resumable staging validation, seal, self-check and pre-cutover abort |
| [`scripts/vault-cutover.js`](scripts/vault-cutover.js) | Durable resumable reverification and exact plaintext deletion |
| [`scripts/vault-check.js`](scripts/vault-check.js) | Read-only authentication of both vaults |
| [`scripts/vault-authorize.js`](scripts/vault-authorize.js) | Locked append-only app-vault authorisation update |
| [`scripts/setup-app-user.js`](scripts/setup-app-user.js) | Read-only exact grant check plus explicit converge/apply mode |
| [`scripts/db-backup.js`](scripts/db-backup.js) | Consistent v2 backup creation |
| [`scripts/db-restore.js`](scripts/db-restore.js) | Strict archive validation and prepared restore |
| [`scripts/lib/backup-format.js`](scripts/lib/backup-format.js) | v2 manifest/container schema |
| [`scripts/rotate-key.js`](scripts/rotate-key.js) | Non-mutating rotation refusal gate |
| [`db/02_least_privilege_user.sql`](db/02_least_privilege_user.sql) | Human-readable grants reference |
| [`db/05_audit_log.sql`](db/05_audit_log.sql) | Audit tables and head seed |
