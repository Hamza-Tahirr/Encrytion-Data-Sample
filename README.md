# CV Collector

A private CV intake web app built with Node.js, Express 5 and MySQL 8. An
authorised operator signs in with a six-digit email code, enters a candidate's
name and email, and uploads their CV. Personal fields and the CV file are
encrypted by the application before they reach MySQL or the disk.

The focus is application-level encryption, least-privilege database access and
tamper-evident audit logging in a small but complete web app.

## Features

- **Email code login.** Six-digit single-use codes with a ten-minute lifetime,
  five attempts per code, a resend cooldown and a per-IP request limit. The
  allowlist in `.env` holds HMACs, not email addresses. Sessions are signed
  `httpOnly`, `SameSite=Strict` cookies.
- **Encryption at rest.** First name, last name, email, original filename and
  the CV bytes are encrypted with AES-256-CBC and a fresh IV, then authenticated
  with HMAC-SHA256 (encrypt-then-MAC). One master key derives eleven separate
  sub-keys with HKDF-SHA256.
- **Lookup without plaintext.** A keyed blind index on the email lets a returning
  candidate be matched, so a new CV is added as another version of the same
  record. A keyed content fingerprint detects an exact duplicate upload.
- **Upload checks.** PDF, DOC and DOCX only, checked by file signature rather
  than extension, with a configurable size limit (5 MB by default). Files are
  held in memory and only written to disk once encrypted.
- **Least-privilege database account.** The web process connects as `cv_app`,
  which has no `DELETE`, `DROP`, `ALTER` or `CREATE`. On startup the server
  compares `SHOW GRANTS` with an exact allowlist and refuses to run if they
  differ.
- **Tamper-evident audit log.** Logins and submissions are written to an
  encrypted, hash-chained `audit_log` table with a signed head stored both in
  MySQL and in `logs/audit-head.json`. The chain is verified at startup.
- **Encrypted backups.** `db:backup` writes an authenticated, encrypted `.cvbak`
  archive of the tables, uploads and audit head. `db:restore` validates an
  archive read-only by default and restores with prepared statements instead of
  running SQL from the archive.
- **No admin panel.** No web endpoint returns decrypted candidate data. Reading
  data is done with local command-line tools that need the master key.
- **Hardened HTTP layer.** Strict Content-Security-Policy and other headers via
  `helmet`, same-origin checks on state-changing requests, and rate limits on
  submissions and login.

## Tech stack

- Node.js 18+, Express 5
- MySQL 8 with `mysql2`
- `multer` (uploads), `helmet`, `express-rate-limit`, `nodemailer`, `dotenv`
- Plain HTML, CSS and JavaScript for the front end (no framework, no inline
  scripts)
- Node's built-in `crypto` module for AES, HMAC and HKDF
- Optional: Python with `python-docx` to rebuild the Word guide in `docs/`

## Project structure

```text
src/
  server.js            Express app, middleware order and startup checks
  config.js            reads and validates .env
  crypto.js            key derivation, field/file encryption, HMACs, blind index
  auth.js, otp.js      login codes, sessions and the allowlist
  audit.js             encrypted audit chain and signed heads
  db.js                MySQL pool and startup grant check
  storage.js           encrypted file storage in uploads/
  fileSignature.js     PDF/DOC/DOCX detection by magic bytes
  validators.js        form field validation
  mailer.js            SMTP delivery and the encrypted development fallback
  routes/              login and submission endpoints
public/                login page, CSS and browser JavaScript
private/index.html     the CV form, served only to signed-in users
db/                    schema, audit tables, grant reference and SQL helpers
scripts/               setup, backup/restore, decryption tools and test suites
docs/                  Word setup and operating guide
ENCRYPTION.md          full cryptographic design and threat model
SETUP-EMAIL-LOGIN.md   login and SMTP setup
```

## Getting started

### Requirements

- Node.js 18 or newer
- MySQL 8 and an administrator account for the one-time setup
- `mysqldump` on `PATH` is used for backups when available; otherwise a
  built-in fallback is used

The project defaults to MySQL port `3307`. If your server uses the usual
`3306`, change `DB_PORT` in `.env`.

### Setup

1. Install dependencies and create the two local config files:

   ```bash
   npm install
   cp .env.example .env
   cp .env.admin.example .env.admin
   ```

   On Windows PowerShell use `Copy-Item` instead of `cp`.

2. Put your MySQL administrator username and password in `.env.admin`. This file
   is only read by the setup and maintenance scripts, never by the web server.

3. Generate a master key and paste the printed `ENCRYPTION_KEY=...` line into
   `.env`:

   ```bash
   npm run keygen
   ```

   Keep a copy of this key somewhere safe and separate from backups. If it is
   lost, the encrypted data cannot be recovered.

4. Check `DB_HOST`, `DB_PORT`, `DB_NAME` and `UPLOAD_DIR` in `.env`, then create
   the schema:

   ```bash
   npm run db:setup
   ```

5. Create the restricted application account. This generates a random password
   for `cv_app`, applies the exact grants and writes the credentials into
   `.env` without printing them:

   ```bash
   npm run db:app-user
   npm run db:app-user -- --check
   ```

6. Authorise your email address and paste the printed `AUTHORIZED_USERS=...`
   line into `.env`:

   ```bash
   npm run authorize -- you@example.com
   ```

7. Verify the audit state and start the server:

   ```bash
   npm run audit:verify
   npm start
   ```

   Open <http://localhost:3000/>. If SMTP is not configured, the login code is
   printed in the server console (development only). See
   [SETUP-EMAIL-LOGIN.md](SETUP-EMAIL-LOGIN.md) to send real emails.

### Environment variables

All settings live in `.env` (see `.env.example` for the full list with
comments). The main ones:

| Variable | Purpose |
|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME` | MySQL connection |
| `DB_USER`, `DB_PASSWORD` | the restricted `cv_app` account, filled in by `npm run db:app-user` |
| `ENCRYPTION_KEY` | 64 hex characters from `npm run keygen` |
| `AUTHORIZED_USERS` | comma-separated HMACs from `npm run authorize` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | email delivery for login codes (optional in development) |
| `MAX_UPLOAD_MB`, `RATE_LIMIT_MAX`, `SESSION_TTL_HOURS` | limits |

`DB_ADMIN_USER` and `DB_ADMIN_PASSWORD` belong only in `.env.admin`. Both files
are git-ignored.

## Commands

| Command | Purpose |
|---|---|
| `npm start` | Check DB grants and audit state, then run the server |
| `npm run dev` | Run with Node watch mode |
| `npm run keygen` | Generate a new master key |
| `npm run authorize -- <email>` | Generate an allowlist HMAC |
| `npm run db:setup` | Create or update the schema (uses `.env.admin`) |
| `npm run db:app-user` | Create or re-tighten the `cv_app` account |
| `npm run db:show` / `npm run db:raw` | Show decrypted rows / the raw ciphertext |
| `npm run decrypt-file -- --list` | List stored CVs; pass a stored filename to decrypt one |
| `npm run audit:verify` | Verify the audit chain and heads |
| `npm run audit:show` | Show decrypted audit entries locally |
| `npm run db:backup` | Create an encrypted `.cvbak` backup |
| `npm run db:restore -- --file <archive>` | Validate a backup (add `--apply` to restore) |
| `npm run fixtures` | Build sample valid and invalid upload files in `test-fixtures/` |
| `npm run mail:test` | Send a test email through the configured SMTP server |

Key rotation is deliberately disabled: `npm run key:rotate` refuses to run
until it can migrate every derived value in one step. Pass `-- --help` to see
what that would involve.

## Tests

These suites run without a database and do not change anything:

```bash
npm run test:auth
npm run test:security
npm run test:backup-format
npm run test:restore
npm run test:rotation
```

`test:auth` needs `TEST_ALLOWED_EMAIL` set to an address that is in
`AUTHORIZED_USERS`.

These need a running MySQL server:

- `npm run test:permissions` checks the live `cv_app` grants; its allowed writes
  are rolled back.
- `npm run test:e2e:isolated` copies the project to a temporary folder, creates
  a throwaway database and account, runs the HTTP end-to-end suite and cleans up.
- `npm run test:backup-roundtrip -- --file <archive>` restores a backup into a
  disposable database and compares every row and file.

## Security notes

Encryption protects the data from someone who only has a copy of the database.
It does not stop a MySQL administrator from deleting or corrupting rows; for
that the project relies on the audit chain, the signed head outside MySQL and
verified backups. Anyone who holds the master key or controls the application
host can read everything. [ENCRYPTION.md](ENCRYPTION.md) covers the byte
formats, the key hierarchy and the full threat model.

Before running this anywhere other than localhost, serve it over HTTPS, set
`NODE_ENV=production`, configure SMTP and keep `.env`, `.env.admin`, `uploads/`,
`logs/` and `backups/` out of source control.

## License

MIT. See [LICENSE](LICENSE).
