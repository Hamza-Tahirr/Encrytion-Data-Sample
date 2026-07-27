# CV / Resume Collector - AES-256 at rest, email-code login, no admin panel

A private CV intake tool. You sign in with a six-digit code emailed to you, enter a
candidate's name and email, attach their CV - and everything is **encrypted with
AES-256** before it is stored: the personal data as ciphertext in MySQL, the CV
file as an encrypted blob on disk.

**Node.js + Express 5 + MySQL 8 + AES-256-CBC.** No build step, no frontend
framework, no third-party crypto library.

## Documentation

| Document | What it covers |
|---|---|
| **[ENCRYPTION.md](ENCRYPTION.md)** | **The technical deep-dive.** Every cryptographic decision, why it was made, and an honest threat model — including a ranked table of how someone would actually get the data, and what is explicitly *not* protected |
| [SETUP-EMAIL-LOGIN.md](SETUP-EMAIL-LOGIN.md) | How the email-code login works, what actually protects a six-digit code, and how to send real email. **Optional** — login already works without any setup |
| [docs/CV-Collector-Guide.docx](docs/CV-Collector-Guide.docx) | 14 chapters for a reader new to databases — tables and keys from zero, the schema, setup, testing, troubleshooting, deployment. Chapter 5 is the encryption walkthrough |
| [db/01_schema.sql](db/01_schema.sql) | The schema, commented line by line, including why every column is the type and size it is |
| [db/03_decrypt_at_db_level.sql](db/03_decrypt_at_db_level.sql) | Decrypting with plain SQL in MySQL Workbench, with all four traps documented |

---

## Three deliberate design decisions

**1. The entire application is behind a login.** Not just an admin area - the CV
form too. An anonymous visitor can reach exactly two things: the login page and
`/api/health`. Nothing else, including the form itself.

**2. There is no admin panel.** There used to be one - a dashboard listing every
candidate, decrypting their details, serving CV downloads and exporting a CSV. It
has been **deleted**: routes, HTML, CSS and JavaScript. Not protected, deleted.
A route that exists can be reached by a middleware mistake or a careless refactor;
code that does not exist cannot. The test suite asserts 404 on every shape of admin
URL so the removal cannot be quietly undone.

**3. No web endpoint anywhere returns decrypted data.** That follows from (2), and
it removed the largest exfiltration surface in the application - the CSV export
decrypted every candidate in one request. Reading now happens through local tools
that need the encryption key and expose no network surface.

```bash
npm run db:show                      # decrypted rows, with integrity status
npm run db:raw                       # the ciphertext MySQL actually stores
npm run decrypt-file -- --list       # stored CVs
npm run decrypt-file -- <filename>   # recover one CV to a normal file
```

Plus [`db/03_decrypt_at_db_level.sql`](db/03_decrypt_at_db_level.sql) and the
one-line stored procedures in [`db/04_decrypt_helpers.sql`](db/04_decrypt_helpers.sql)
for MySQL Workbench.

---

## Quick start

```bash
npm install
npm run keygen                          # generate an encryption key -> paste into .env
npm run authorize -- you@example.com    # authorise your email address
npm run db:setup -- --with-app-user     # create database, tables, view, restricted user
npm start                               # http://localhost:3000
```

**That is all - no email provider needed to start.** With no SMTP configured the
six-digit login code is printed in the terminal running `npm start`, so you can use
the whole application immediately. To send real email later, see
**[SETUP-EMAIL-LOGIN.md](SETUP-EMAIL-LOGIN.md)**.

| URL | Who can reach it |
|---|---|
| `http://localhost:3000/` | **Signed in only.** Redirects to `/login` otherwise. |
| `http://localhost:3000/login` | Anyone - it is the way in |
| `http://localhost:3000/api/health` | Anyone. Monitoring needs it; it exposes nobody. |
| `/admin`, `/api/admin/*` | **Nobody. 404. It does not exist.** |

## ⚠️ Three things specific to this machine

1. **MySQL runs on port 3307**, not the default 3306. Every tutorial says 3306
   and will fail with error 10061.
2. **The MySQL user is `HamzaTahir`** - one word, no space.
3. **`ENCRYPTION_KEY` in `.env` is not recoverable if lost.** Every encrypted row
   and every stored CV becomes permanently unreadable. Keep an offline copy,
   stored separately from your database backups.

---

## Login: a six-digit code by email

Type your address, a code arrives, type it in. There is **no password** - nothing
to phish, nothing reused from another breach, nothing for us to store and get
wrong. The credential lives for ten minutes and works once.

Access is limited to specific email addresses, and **those addresses are not
stored anywhere in plaintext**. `.env` holds a keyed HMAC of each one, so reading
the config, the repository, or the whole disk tells you nothing about who is
allowed in.

```bash
npm run authorize -- someone@example.com          # generate an allowlist entry
npm run authorize -- --check someone@example.com  # is this address allowed?
npm run authorize -- --list                       # how many entries exist
```

`--list` cannot show the addresses - the hash is one-way, which is the point.

### Why an HMAC and not a plain SHA-256

A work email is guessable. Given `sha256(...)` in a config file and knowledge of
the domain, an attacker generates hashes for `firstname.lastname@company.com` and
a few hundred obvious variants and matches in under a second - the same reason
unsalted password hashes fail. The HMAC mixes in a key, so without
`ENCRYPTION_KEY` not even one candidate hash can be computed.

### What actually protects a six-digit code

Not its secrecy - a million possibilities can be exhausted in under a second.
**Three limits** do the work:

```
1,000,000 codes / 5 attempts each   =  200,000 codes needed
at 5 code requests per 15 minutes   =  600,000 minutes
                                    =  about 1.1 YEARS of continuous attack
```

On the fifth wrong guess the code is **destroyed**, not merely rejected. Codes
live ten minutes, work once, and requesting a new one invalidates the old. Loosen
any of the three and that sum collapses - drop the attempt cap alone and it
becomes seconds.

The code is never stored in plaintext, only a keyed HMAC of it bound to the email
address. It is also bound to the browser that asked, via a signed `httpOnly`
challenge cookie.

**The response never reveals whether an address is authorised** - identical
message either way, and the email send is deliberately not awaited so the timing
matches too. Otherwise the login form would be an oracle for the allowlist, and
storing only a hash of the address would have bought nothing.

Sessions are HMAC-signed tokens in an **httpOnly** cookie, so JavaScript cannot
read them and an XSS bug cannot steal one. `SameSite=Strict` means no cross-site
request carries them at all; `requireSameOrigin` is a second, independent layer.

**Revocation is immediate.** The allowlist is re-checked on *every request*, not
just at login, so removing an entry locks that person out within one request.
Incrementing `SESSION_EPOCH` invalidates every session at once.

### ⚠️ Rotating the encryption key breaks the allowlist

The authorisation hashes are keyed from `ENCRYPTION_KEY`. Rotate that key and every
entry in `AUTHORIZED_USERS` stops matching - `npm run key:rotate` cannot fix it,
because it has no way of knowing which addresses the hashes came from. The symptom
is unmistakable: nobody can sign in, and every attempt logs `LOGIN DENIED` for an
address that used to work. Re-run `npm run authorize --` for each person.

---

## See the encryption for yourself

```bash
npm run db:raw     # the ciphertext MySQL actually stores - what a thief gets
npm run db:show    # the same rows, decrypted, with an integrity column
```

Run them back to back. The only difference between the two outputs is possession
of one 32-byte key.

## Decrypting at the database level

```bash
npm run keygen -- --show    # prints the AES key + example SQL
```

Then in MySQL Workbench:

```sql
SET @key = UNHEX('<the 64 hex characters that printed>');
SET block_encryption_mode = 'aes-256-cbc';   -- WITHOUT THIS YOU GET NULL

SELECT id,
       CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv)
            AS CHAR CHARACTER SET utf8mb4) AS first_name,
       CAST(AES_DECRYPT(email_ct, @key, email_iv)
            AS CHAR CHARACTER SET utf8mb4) AS email
  FROM candidates;
```

Or one line, via a stored procedure ([`db/04_decrypt_helpers.sql`](db/04_decrypt_helpers.sql)):

```sql
CALL cv_collector.sp_candidates('<your 64 hex chars>');
```

**Four traps**, all documented in [`db/03_decrypt_at_db_level.sql`](db/03_decrypt_at_db_level.sql):
forgetting `SET block_encryption_mode` (MySQL defaults to `aes-128-ecb`, which
ignores the IV); forgetting `UNHEX` (MySQL silently folds a 64-byte key down to
32); forgetting `CHARACTER SET utf8mb4` (non-English names return as mojibake); and
expecting integrity checking (`AES_DECRYPT` cannot verify our HMAC, so SQL results
are unauthenticated).

---

## Commands

| Command | Does |
|---|---|
| `npm start` / `npm run dev` | Run the server (dev = auto-restart) |
| `npm run keygen` | Generate a new 256-bit master key |
| `npm run keygen -- --show` | Print the AES key for MySQL, with example SQL |
| `npm run authorize -- <email>` | Add an address to the login allowlist |
| `npm run authorize -- --check <email>` | Is this address authorised? |
| `npm run key:rotate -- --new-key <hex> --yes` | Re-encrypt everything under a new key |
| `npm run db:setup -- --with-app-user` | Create schema + restricted `cv_app` user |
| `npm run db:migrate-encrypt -- --yes` | Convert an existing **plaintext** database |
| `npm run db:show` | All data, **decrypted**, with integrity status |
| `npm run db:raw` | The **ciphertext** MySQL really stores |
| `npm run db:check` | Structure, indexes, foreign keys, encryption columns |
| `npm run db:seed` | Post sample submissions through the real API |
| `npm run db:reset -- --yes` | Delete all data and files (keeps the schema) |
| `npm run decrypt-file -- --list` | List stored files with their real names |
| `npm run decrypt-file -- --all ./out` | Recover every CV to normal files |
| `npm run fixtures` | Regenerate sample test files |
| `npm run test:auth` | Run the 60 authentication tests |
| `npm run test:e2e` | Run the 92 end-to-end tests |

## Testing

```bash
# Terminal 1 - the suite requests several codes quickly, so relax the limits
$env:RATE_LIMIT_MAX=500
$env:OTP_MAX_REQUESTS_PER_WINDOW=500
$env:OTP_RESEND_COOLDOWN_SECONDS=1
npm start

# Terminal 2
npm run test:e2e
npm run test:auth      # needs no server and no email provider
```

**152 tests passing** - 92 end-to-end + 60 authentication. Real server, real
MySQL, real files, real login flow; nothing mocked.

```
End-to-end (92)                          Authentication (60)
1. Valid submissions ............  7     1. Code generation ..........  4
2. Returning candidates .........  6     2. Issue and verify .........  9
3. Text field validation ........  9     3. Code binding .............  3
4. File validation (magic bytes)  12     4. Expiry and cooldown ......  5
5. The login gate .............. 25     5. Codes hashed at rest .....  3
6. The admin surface is gone ....  5     6. The email allowlist ......  7
7. Delete and cascade ...........  2     7. Anti-enumeration .........  4
8. Headers & edge cases .........  7     8. The challenge cookie .....  6
9. Encryption at rest .......... 19     9. Session tokens ...........  6
                                        10. Per-request validation ..  4
                                        11. Cookie handling .........  5
                                        12. Email delivery ..........  3
```

Section 5 walks the **real login flow over HTTP** - request a code, read it from
the log, submit it, get a session - as well as proving the gate cannot be walked
past. A gate you can only open by forging the key is not a gate anyone has proved
works.

**Section 5** also proves the gate is real, not decorative: `/index.html` cannot
be fetched to walk past it, and an unauthenticated `POST /api/submissions` writes
nothing.

**Section 6** asserts every admin URL is 404 **even with a valid session**, that no
admin file remains on disk, and that no source file mounts an admin router.

**The auth suite** checks the parts that carry the security argument: codes are
uniformly distributed with no modulo bias and keep their leading zeros; the
attempt cap *destroys* the code rather than rejecting it; a code is single-use,
bound to one address and one browser; an expired code is refused; the plaintext
code appears nowhere in the store; an unauthorised address gets a byte-identical
response; and a correct code for an unauthorised address still cannot sign in.

---

## How the encryption works

```
Algorithm  :  AES-256-CBC
Key        :  one master key in .env -> six HKDF sub-keys
IV         :  16 random bytes, FRESH FOR EVERY VALUE
Integrity  :  HMAC-SHA256 over (iv || ciphertext), encrypt-then-MAC
Searchable :  HMAC-SHA256 blind index on email
Library    :  node:crypto (OpenSSL). No npm crypto packages.
```

**Why CBC and not GCM?** GCM is the better mode, but MySQL's `AES_DECRYPT()`
supports only ECB and CBC. Since decrypting from SQL was a requirement, CBC was
the only interoperable choice. CBC has no integrity protection, so every row and
file carries an HMAC that is verified on read.

**Six sub-keys, one purpose each** (HKDF, RFC 5869): field encryption, blind
index, row/file integrity, content fingerprint, session signing, login allowlist.
Reusing one key across different algorithms is how subtle breaks happen. It also
means the key handed out for SQL decryption can read field values but cannot forge
a MAC, compute a blind index or sign a session.

### The problem encrypting a column creates

A fresh random IV means the same email produces different ciphertext every time.
That instantly breaks **both** `UNIQUE (email)` and `WHERE email = ?` - the two
things the "have we seen this person before?" logic depends on.

The fix is a **blind index**: `HMAC-SHA256(key, lower(trim(email)))`, stored in
its own column and indexed. Deterministic, so UNIQUE and exact lookup work again.
Keyed, so a stolen database cannot be matched against a list of known addresses.
It leaks equality - you can tell two rows share an email without knowing what it
is - which is the unavoidable price of a searchable encrypted column.

### What is encrypted

| Encrypted | Not encrypted, deliberately |
|---|---|
| First name, last name | `stored_filename` (random, we generated it) |
| Email address (+ blind index) | File extension, MIME type, sizes |
| Original filename | Timestamps |
| **The CV file contents** | Foreign keys and ids |

Encrypt what identifies a person; leave what you need to operate on. Encrypting a
size column buys no privacy and costs you every statistic.

### File format on disk

```
[ 6 bytes magic "CVENC\x01" ][ 16 bytes IV ][ ciphertext ][ 32 byte HMAC ]
```

Self-contained on purpose: `uploads/` plus the key recovers everything even if the
database is lost. Overhead is 55-70 bytes per file.

### What encryption costs you

| Operation | Now |
|---|---|
| Find by exact email | **Unchanged** - blind index, one indexed seek |
| Substring search | **Impossible in SQL.** Decrypt and filter in code |
| Sort by name | **Impossible in SQL** - would sort by random ciphertext |
| `CONCAT` a full name | Moves to the application |
| COUNT / SUM / GROUP BY on metadata | **Unchanged** |
| JOIN between tables | **Unchanged** - matches on an unencrypted id |
| Insert a row by hand in SQL | **No longer possible** - needs a valid MAC and blind index |

None of this is an implementation flaw; it is the inherent shape of encrypted
data. Anything claiming otherwise is either keeping a searchable derivative or not
really encrypting.

---

## Layout

```
db/          Encrypted schema, least-privilege user, DB-level decryption SQL,
             one-line stored procedures, 18 inspection queries
src/         crypto.js (ALL encryption), auth.js (ALL authentication),
             otp.js (login codes), mailer.js (delivery + dev fallback),
             server, config, db, validators, fileSignature, storage, routes/
public/      CSS and JS only, plus login.html. No page containing data.
private/     index.html - the CV form. NOT public; served only after login.
uploads/     Encrypted CVs. Git-ignored, never served over HTTP at all.
backups/     mysqldump output. Git-ignored - a pre-migration dump is PLAINTEXT.
logs/        Login codes, when no SMTP is set. Git-ignored - readable = sign-in.
scripts/     keygen, authorize-user, rotate-key, migrate-encrypt, decrypt-file,
             show-raw, show-data, setup-db, check-db, reset-data, seed-demo,
             make-fixtures, e2e-test, auth-test, make-guide
docs/        The Word guide
```

Two files hold everything security-critical, so auditing means reading two files
rather than tracing calls across ten:

- [`src/crypto.js`](src/crypto.js) - every encryption operation
- [`src/auth.js`](src/auth.js) - every authentication decision

## Other security

Uploads are validated by **magic bytes**, not by extension or the
browser-supplied `Content-Type` - both trivially faked. A `.exe` renamed to
`.pdf` is rejected, and so is a plain `.zip` renamed to `.docx` (which defeats
code checking only the ZIP signature, since a DOCX *is* a ZIP).

Also: prepared statements everywhere, `textContent` instead of `innerHTML` on
every rendered value, strict CSP with no `unsafe-inline`, timing-safe comparisons,
generated filenames, transactional writes, rate limiting, and uploads never served
over HTTP at all.

Chapters 9 and 10 of the guide cover all of it, plus an honest list of what is
**not** protected.

---

## Not ready for the public internet

Add HTTPS (encryption at rest does nothing for data in transit, and the session
cookie only gets its `Secure` flag when `NODE_ENV=production`), configure SMTP —
**mandatory**, the console fallback refuses to start in production — move the key
into a managed service (KMS / Key Vault / Vault) instead of `.env`, configure
backups of the database **and** `uploads/` **and** the key separately, and add
virus scanning. Chapter 13 of the guide has the full list.

One honest limitation of email codes: **a code sent to an inbox is only as strong
as that inbox.** If the mailbox is compromised, so is this. That is the trade-off
of using email as the factor.

**`.env` holds the database password, the encryption key, the SMTP password and
the login allowlist.** It is git-ignored and must stay that way - committing it would make
every encrypted row readable and let anyone add themselves to the allowlist. Check
`git status` before every push.
