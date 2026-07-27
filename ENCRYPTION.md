# Encryption: what was done, how, and how safe it actually is

This is the technical deep-dive. It documents every cryptographic decision in the
project, why it was made, what it protects against — and, in the last third, an
honest account of what it does **not** protect against.

Nothing here is aspirational. Every claim is backed by code you can read and a test
you can run.

- All encryption lives in one file: [`src/crypto.js`](src/crypto.js)
- All authentication lives in one file: [`src/auth.js`](src/auth.js)
- 152 automated tests: `npm run test:e2e` (92) and `npm run test:auth` (60)

---

## 1. Summary

| | Value |
|---|---|
| Algorithm | **AES-256-CBC** |
| Key size | 256 bits (32 bytes) |
| IV | 16 random bytes, **fresh for every single value** |
| Integrity | **HMAC-SHA256**, encrypt-then-MAC |
| Searchable field | HMAC-SHA256 **blind index** |
| Key derivation | **HKDF-SHA256** (RFC 5869), one master key to seven sub-keys |
| Library | `node:crypto` — a binding onto **OpenSSL** |
| Third-party crypto packages | **None** |
| Key storage | `.env`, git-ignored |
| Where decryption is possible | The application, local CLI scripts, and MySQL itself |

### What is encrypted

| Data | Encrypted | Why |
|---|---|---|
| First name | **Yes** | Directly identifies a person |
| Last name | **Yes** | Directly identifies a person |
| Email address | **Yes** (+ blind index) | Directly identifies a person |
| Original filename | **Yes** | `Hamza_Tahir_CV.pdf` identifies someone just as well as the name column |
| **The CV file contents** | **Yes** | By far the most sensitive item — name, email, phone, address, work history |

### What is deliberately **not** encrypted

| Data | Why not |
|---|---|
| `id`, `candidate_id` | Meaningless integers. Other tables reference them; encrypting them would break every JOIN |
| `stored_filename` | We generated it ourselves from 128 bits of randomness. It reveals nothing |
| `file_extension`, `mime_type` | Three possible values. Identify nobody, and you need to filter and count by them |
| `file_size_bytes`, `encrypted_size_bytes` | Numbers. Needed for `Content-Length` and for storage totals |
| `created_at`, `updated_at`, `uploaded_at` | Needed for sorting and for "today's uploads". A timestamp alone is not personal data |

> **Encrypting everything is a beginner's instinct and a mistake.** Encrypt what
> identifies a *person*; leave what you need to *operate on*. Encrypt a size
> column and you buy no privacy while losing every statistic you can compute in
> SQL. Every column you encrypt is a column you can no longer sort, filter, group
> or sum in the database.

---

## 2. Why AES-256-CBC and not GCM

GCM is the better mode. It authenticates the data for you in one step, it is
faster on modern hardware, and it is what you would reach for by default.

**We cannot use it, because MySQL cannot decrypt it.** `AES_DECRYPT()` supports
only ECB and CBC. Since being able to decrypt from plain SQL was a hard
requirement, CBC was the only interoperable choice.

This was verified empirically before a line of code was written:

```
Node encrypts  -> MySQL decrypts   : byte-identical ciphertext, works
MySQL encrypts -> Node decrypts    : works

MySQL's DEFAULT block mode         : aes-128-ecb   <-- a trap
  only 128-bit, and ECB ignores the IV entirely
A short or text key                : MySQL XOR-folds it differently to Node
  so the key must be exactly 32 raw bytes, passed via UNHEX()
```

### The consequence, and how it is handled

CBC on its own is **malleable**: someone with write access to the database can
flip bits in the ciphertext and change what it decrypts to, and nothing in the
cipher will object. That is a real weakness, not a theoretical one.

So every row and every file additionally carries an **HMAC-SHA256** which the
application verifies on read. AES-CBC plus HMAC-SHA256 in encrypt-then-MAC order
is a standard, well-understood construction — it is what TLS 1.2 cipher suites
used for years. Section 6 covers it.

---

## 3. Why no npm crypto package

`node:crypto` is a binding onto **OpenSSL** — the open-source library that also
underpins nginx, curl, Apache, Python and most of the internet. Decades of
review, FIPS-validated, and already installed.

The alternatives were rejected for specific reasons:

- **`crypto-js`, `sjcl`, `node-forge`** implement AES in pure JavaScript. Slower,
  and without the constant-time guarantees a native implementation provides.
- **`crypto-js`** in particular defaults to a weak, non-standard key derivation
  (a single MD5 pass, `EVP_BytesToKey`) and is the origin of a great many
  insecure tutorials.
- Every extra dependency is a supply-chain risk. Encryption is the one area of an
  application where "no dependencies" is genuinely the safer answer.

---

## 4. Key management: one master key, seven sub-keys

`.env` holds **one** 256-bit master key, generated with `crypto.randomBytes` (the
OS entropy pool — never `Math.random`, which is a seeded PRNG whose output can be
reconstructed from a few samples).

At startup, **HKDF-SHA256** derives seven independent sub-keys from it, each
labelled with its purpose:

```
ENCRYPTION_KEY  (32 bytes, in .env)
        |
        |  HKDF-SHA256, one label per purpose
        v
 ┌──────┴──────┬────────────┬────────────┬─────────┬───────────┬──────┐
 v             v            v            v         v           v      v
encryption  blindIndex    mac      fingerprint  session   allowlist   otp
    |            |         |            |          |          |        |
AES-256-CBC  keeps email  detects   duplicate    signs    hashes the  hashes
on fields    searchable  tampering  detection   login     authorised  the
and files                                       cookies    emails    login
    |                                                               codes
    └──► this is the only sub-key handed out for SQL decryption
```

### Why not use the same key for all seven?

Because reusing one key across different algorithms is how subtle breaks happen.
If the same key both encrypts and MACs, certain constructions let an attacker use
one operation as an oracle for the other. The rule is: **one key, one purpose.**
HKDF makes following that rule free — the sub-keys are cryptographically
independent, so learning one tells you nothing about the master or the others.

There is a practical benefit too. The key printed by `npm run keygen -- --show`
for use in MySQL Workbench is the **encryption sub-key only**. Someone holding it
can read field values but cannot compute a blind index, forge an integrity MAC, or
sign a session cookie. Least authority for the job.

### The salt

HKDF's salt is a fixed application string, not random. That is correct here:
HKDF's salt adds entropy when the input key material is weak (a password, say).
Our master key is already 256 bits of CSPRNG output, so there is no weakness to
compensate for — and a fixed salt keeps the derivation reproducible, which it must
be, or yesterday's data could not be decrypted.

**Verified by test:** `npm run test:auth` asserts all seven sub-keys are 32 bytes
and mutually distinct.

---

## 5. The initialisation vector

**This is the single most important implementation detail in the project.**

In CBC the IV is XORed into the first plaintext block. Encrypt the same value
twice with the same key **and** the same IV and you get byte-identical ciphertext.
An attacker reading the database could then see that rows 4 and 91 hold the same
email address, that these thirty rows share a surname — all **without decrypting
anything**.

That is exactly the pattern leakage that makes ECB mode notorious. So:

> **A fresh, cryptographically random IV is generated for every single value
> encrypted.** Not per row. Not per session. Per value.

See it for yourself — run this twice and compare:

```sql
SET block_encryption_mode = 'aes-256-cbc';
SELECT HEX(AES_ENCRYPT('hello@example.com', @key, RANDOM_BYTES(16))) AS run_1,
       HEX(AES_ENCRYPT('hello@example.com', @key, RANDOM_BYTES(16))) AS run_2;
```

### Why each field gets its own IV, not one per row

Reusing an IV with the same key across different values leaks equality between
them. Encrypting `"Ali"` as both first and last name with a shared IV would
produce identical ciphertext, revealing that the two fields match. One IV per
value removes that.

### The IV is not a secret

It is stored in plain sight, in its own column next to the ciphertext. An IV only
has to be **unpredictable** and **never reused with the same key**. Every TLS
connection on the internet transmits its IVs in the clear. If the IV had to be
secret it would be a second key, and you would have the same problem twice over.

**Verified by test:** encrypting the same value twice produces different
ciphertext and different IVs, and both decrypt back to the same plaintext.

---

## 6. The problem nobody warns you about

Encrypting a column properly — with a random IV per value — **destroys your
ability to search it or constrain it**. Two things break the instant you do it:

1. **`UNIQUE (email)` stops preventing duplicates.** Two rows for the same person
   hold different bytes, so the index sees two different values and happily stores
   both.

2. **`WHERE email = ?` can never match.** To build the ciphertext to search for,
   you would have to know which random IV was used — and you don't.

Both matter enormously here. The entire "have we seen this person before?" logic
depends on looking a candidate up by email and on the database refusing
duplicates. Encrypt the column naively and you silently lose both, **with no error
to tell you**.

### The fix: a blind index

Alongside the encrypted value, store a second column:

```
email_blind_index = HMAC-SHA256(blind_index_key, lower(trim(email)))
```

It is **deterministic** — the same email always produces the same 64 hex
characters. So:

- `UNIQUE (email_blind_index)` — duplicate people are impossible again
- `WHERE email_blind_index = ?` — an instant, index-backed lookup

```sql
-- Searching an ENCRYPTED column, with an index, instantly.
-- MySQL never sees the email address at all.
SELECT id FROM candidates WHERE email_blind_index = ?;
```

### Why HMAC and not a plain SHA-256

There are only so many real email addresses in the world. An attacker with a
stolen database could hash a billion of them and match — the same reason unsalted
password hashes fail. HMAC mixes in a secret key they do not have, so they cannot
compute even one candidate hash. The index is *blind*: useful to us, meaningless
to them.

**Verified by test:** the stored value is not the email, contains no `@`, is not
a plain SHA-256 of the address, and a different key produces a different hash.

### Normalisation lives inside the function

The blind index must be computed over exactly the same bytes every time, or
lookups **silently miss** — and "silently" is the dangerous word. A failed lookup
raises no error; it just returns no rows, so the application concludes it has
never seen this person and creates a duplicate.

`blindIndex()` therefore does the full normalisation itself — strip control and
zero-width characters, trim, lowercase — rather than trusting callers.

This was a real bug, caught by the test suite. The write path passed an email
already cleaned by `validators.js`; the read path (admin search) passed
`req.query.q` almost raw. The same address could produce two different indexes
depending on which code path computed it. The lesson generalises: **when a
function's correctness depends on its input being canonical, canonicalise inside
the function.** Do not document a precondition and hope every caller honours it.

### What a blind index still leaks — stated plainly

**Equality.** Anyone with the database can tell that two rows share the same email,
even though they cannot tell what it is.

That is the unavoidable price of making an encrypted column searchable, and it is
the accepted trade-off. The alternative is a column you can never query at all.

---

## 7. Integrity: why encryption alone is not enough

Encryption gives **confidentiality** — an attacker cannot read the data. It does
not give **integrity** — with CBC, an attacker with write access can corrupt
records in ways that decrypt to different plaintext, silently.

So every row carries an HMAC-SHA256 over its stored bytes, verified on every read.

### Encrypt-then-MAC

We MAC the **ciphertext**, not the plaintext, and verify **before** attempting
decryption. Malformed data never reaches the cipher — which is what closes
**padding oracle attacks**, a real and practical break against CBC.

### The MAC is bound to the row

It includes the blind index. Without that, an attacker could copy one person's
encrypted name columns onto another person's record: every value would still
decrypt fine, and a MAC over just those values would still verify. You would
simply have the wrong name against the wrong email, undetectably.

### Length prefixes

Each part is length-prefixed before hashing. Without that, the concatenation of
`("ab","c")` and `("a","bc")` would be identical, so one row's MAC could be
replayed onto a different row whose fields split differently.

### Constant-time comparison

MAC comparison uses `crypto.timingSafeEqual`. A plain `===` on a hex string stops
at the first differing character, which leaks — through timing — how many leading
characters matched. Measured enough times, that is enough to forge a MAC one
character at a time.

### See it work

Change one byte of a ciphertext column in Workbench, then run `npm run db:show`.
The row's integrity column reads **FAILED** and the values are withheld rather
than displayed. `db/queries.sql` section 18 has a ready-made experiment wrapped in
a transaction so you can try it and roll it back.

**Verified by test:** tampering with one byte is detected; the tampered value does
*not* silently decrypt back to the original; restoring the byte makes the MAC
verify again; and `npm run db:show` reports the failure.

---

## 8. Content fingerprint

Duplicate detection uses a **keyed** fingerprint of the file's plaintext bytes:
`HMAC-SHA256`, not a bare `SHA-256`.

Why keyed? A plain hash is computable by anyone. Someone holding a stolen database
and a copy of a particular document could hash it and prove that a specific person
submitted that specific file — a genuine confidentiality leak, even though a hash
cannot be reversed into the document.

With HMAC the fingerprint is only computable with our key, so it is useful to us
for deduplication and worthless to anyone else. It remains deterministic, so
deduplication works exactly as before — including when the same file is re-uploaded
under a different name.

---

## 9. File encryption

Every stored CV is a self-contained encrypted blob:

```
[ 6 bytes magic "CVENC\x01" ][ 16 bytes IV ][ AES-256-CBC ciphertext ][ 32 byte HMAC ]
```

Overhead is 54 bytes fixed plus 1–16 bytes of PKCS#7 padding — so 55 to 70 bytes
per file. A 13,808-byte document becomes 13,878 bytes on disk.

### Self-contained on purpose

We could store the IV in the database and keep only raw ciphertext on disk. We do
not, because then losing the database would make every file permanently
undecryptable **even though you still had the key**. As written, the `uploads/`
folder plus `ENCRYPTION_KEY` recovers everything. A much better failure mode, for
54 bytes.

### The plaintext never touches the disk

`multer` is configured with `memoryStorage`, not `diskStorage`. `diskStorage`
writes the file **before** any of our code runs — which would mean the plaintext
reaches the filesystem, and even if we encrypted it a moment later and deleted the
original, the unencrypted bytes would remain recoverable from free space.
Encryption at rest that briefly writes plaintext to rest is not encryption at rest.

### Validation happens before encryption

It has to. You cannot check that ciphertext looks like an email address, and once
encrypted a PDF and an `.exe` are both indistinguishable random bytes with no
signature left to inspect. Validate, then encrypt — never the other way round.

### The original format signature is gone

`%PDF-` is no longer at the start; `word/document.xml` is nowhere in the bytes.
Double-clicking a file in `uploads/` gives an error, which is the intent.

**Verified by test:** the file on disk does not match the plaintext; decrypting
gives back a byte-identical original; the PDF/DOCX signatures are absent; the
overhead is 55–70 bytes and the ciphertext is a multiple of the AES block size; a
tampered file is refused; a truncated file is detected; and the wrong key is
rejected outright (because the HMAC is checked first).

### Ordering inside the transaction

The file is written **before** the resume row is inserted — the opposite of the
unencrypted version. The row must store the file's HMAC and its encrypted size,
and neither value exists until the file has actually been encrypted. Consistency
still holds because both steps sit inside the same transaction, and a failure
deletes the file that was just written.

---

## 10. Decrypting at the database level

This works, and the whole design was shaped around it — AES-256-CBC rather than
GCM exists precisely so MySQL can read the same ciphertext.

```bash
npm run keygen -- --show    # prints the derived AES key + example SQL
```

```sql
SET @key = UNHEX('<the 64 hex characters that printed>');
SET block_encryption_mode = 'aes-256-cbc';
SELECT LENGTH(@key);   -- must print 32, not 64

SELECT id,
       CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv)
            AS CHAR CHARACTER SET utf8mb4) AS first_name,
       CAST(AES_DECRYPT(email_ct, @key, email_iv)
            AS CHAR CHARACTER SET utf8mb4) AS email
  FROM candidates;
```

Ready-made, fully commented queries: [`db/03_decrypt_at_db_level.sql`](db/03_decrypt_at_db_level.sql).
One-line stored procedures: [`db/04_decrypt_helpers.sql`](db/04_decrypt_helpers.sql).

### Four traps

| Trap | What happens |
|---|---|
| **Forgetting `SET block_encryption_mode`** | MySQL's default is `aes-128-ecb` — only 128-bit, and ECB ignores the IV entirely. You get `NULL` or silently wrong bytes and no hint why. It is a **session** setting: every new Workbench tab needs it again |
| **Forgetting `UNHEX`** | Passing the hex *string* gives MySQL a 64-byte key, which it silently XOR-folds down to 32 — a different key, and garbage output |
| **Forgetting `CHARACTER SET utf8mb4`** | Non-English names return as mojibake. The plaintext was UTF-8 encoded before encryption, so it must be decoded as UTF-8 after |
| **Expecting integrity checking** | `AES_DECRYPT` knows nothing about our HMAC. A SQL result is **unauthenticated** — MySQL will happily return altered plaintext from a tampered row, where the application refuses it |

**Verified by test:** MySQL decrypts what Node encrypted, including Unicode; and
with the wrong block mode it recovers nothing.

### What cannot be done from SQL, by design

- **Compute a blind index.** The blind-index key is deliberately a *different*
  sub-key. Compromising the field-decryption key should not also let someone build
  lookup indexes over the whole table.
- **Verify a MAC.** MySQL cannot compute it — different key, and a specific
  length-prefixed input format.
- **Decrypt a CV file.** They are on disk, not in the database, and use a magic
  header plus trailing HMAC that `AES_DECRYPT` knows nothing about. Use
  `npm run decrypt-file`.
- **Insert a valid row by hand.** A valid row needs correct ciphertext, a matching
  blind index and a valid MAC. That is a genuine consequence worth knowing: **the
  application is the only thing that can write valid data.**

---

## 11. The login is also cryptography

Login is a six-digit code emailed to an authorised address. Two parts of it are
cryptographic.

### The codes

The plaintext code is **never stored** - only `HMAC-SHA256(otp_key, blindIndex + ":" + code)`.
Same reasoning as a password database: a memory dump, a swap file, or a future
version that persists this to MySQL should not hand over a set of currently-valid
login codes.

It is an HMAC rather than a plain hash because six digits is far too little entropy
for a bare hash to protect - all million can be precomputed instantly. The key is
what makes hashing the code meaningful at all.

The email's blind index is mixed in, which **binds the code to the address it was
issued for**. Without that, a code emailed to one person could be redeemed as
somebody else - you would need only the six digits, not the identity.

Codes come from `crypto.randomInt`, which is uniform and cryptographically secure.
Two wrong ways worth naming: `Math.random()` is a seeded PRNG whose state can be
recovered from a few outputs, so seeing one code would let you compute the next;
and `randomBytes(3) % 1000000` has modulo bias, because 2^24 does not divide evenly
by a million.

What actually protects the code is not its secrecy but three limits - five
attempts (after which it is *destroyed*), ten minutes, and a rate limit on
requests. See SETUP-EMAIL-LOGIN.md for the arithmetic: together they turn a
one-second brute force into roughly a year.

### The allowlist

**The authorised email address is not stored anywhere in plaintext.** `.env` holds:

```
AUTHORIZED_USERS=<64 hex characters>
```

which is `HMAC-SHA256(allowlist_key, lower(trim(email)))`. Reading the config, the
repository, or the whole disk tells you nothing about who is allowed in.
`npm run authorize -- --list` cannot show the addresses either — the hash is
one-way, which is the point.

### Why HMAC and not SHA-256, again

A work email is guessable. Given `sha256(...)` in a config file and knowledge of
the domain, an attacker generates hashes for `firstname.lastname@company.com` and
a few hundred obvious variants and matches in under a second. The HMAC key removes
that entirely.

### Constant-time, and no short-circuit

`isAllowlisted` compares against **every** entry in constant time and does not stop
at the first match. Short-circuiting would leak, through timing, information about
the *list* — roughly how many entries exist and where a near-miss fell.

### Re-checked on every request

Not just at login. Remove an entry from `AUTHORIZED_USERS` and that person's next
request fails, rather than their existing session staying valid for hours.
Revocation you cannot rely on is not revocation.

### ⚠️ Rotating the encryption key breaks the allowlist

The authorisation hashes are keyed from a sub-key of `ENCRYPTION_KEY`. Rotate that
key and **every entry stops matching** — `npm run key:rotate` cannot fix it,
because it has no way of knowing which addresses the hashes came from. The symptom
is unmistakable: nobody can sign in, and every attempt logs `LOGIN DENIED` for an
address that used to work. Re-run `npm run authorize --` for each person.

---

## 12. Key rotation

You **cannot** simply edit `ENCRYPTION_KEY` in `.env`. Every existing row was
encrypted with the old key; change it and the application throws `bad decrypt` on
every read. The data is not corrupted — it is inaccessible with the key you now
have. People do this and conclude their data is lost.

Rotation is a real operation, and there is a script for it:

```bash
# 1. Back up FIRST
mysqldump -h 127.0.0.1 -P 3307 -u <user> -p --single-transaction \
  cv_collector > backups/before-rotation.sql
Compress-Archive -Path uploads\* -DestinationPath backups/uploads-before-rotation.zip

# 2. Generate a new key
npm run keygen

# 3. Rotate. .env must STILL CONTAIN THE OLD KEY while this runs.
npm run key:rotate -- --new-key <the new 64 hex chars> --yes

# 4. NOW put the new key in .env, and restart
npm start

# 5. Re-authorise every account (see section 11)
npm run authorize -- your@email.com
```

The script:

- verifies each row's **old** MAC before touching it, so it cannot launder existing
  tampering into a valid new MAC
- verifies each re-encrypted value round-trips before committing it
- writes files to a temp path and **renames** over the original — `rename` is
  atomic, so a crash leaves the file entirely old or entirely new, never a mixture
- keeps `.oldkey` backups of every file until the whole run succeeds
- does a full verification pass at the end
- refuses a no-op rotation to the same key

**The part people miss when doing this by hand:** the blind index changes too. It
is an HMAC keyed from the master key, so a new master key means a new index for the
same email. Miss it and every "have we seen this person?" lookup silently stops
matching — duplicate candidates start appearing and nothing errors.

**Verified in practice:** a rotation was performed on real data. Same plaintext
recovered, all ciphertext changed, all blind indexes changed, and a real document
came back byte-for-byte identical afterwards.

---

## 13. How safe is this, honestly

Nobody breaks AES-256. 2^256 possible keys is more than there are atoms in the
observable universe; no supercomputer, cluster or agency brute-forces it. **The
cipher is never the weak point.**

So the real question is not "how strong is the encryption" but **"how many places
does the key exist, and who can reach them?"**

Here is the honest ranking of how someone would actually get the data, easiest
first.

| # | Route in | Difficulty | What is needed |
|---|---|---|---|
| 1 | **Read `.env`** | 🔴 Trivial | Filesystem access as any user on the machine |
| 2 | **A pre-migration plaintext backup** | 🔴 Trivial | A `mysqldump` taken *before* encryption was enabled contains everything in the clear. Encryption is bypassed entirely |
| 3 | **The key pasted into a query / chat / screenshot** | 🔴 Trivial | It then lives in MySQL's query log, `SHOW PROCESSLIST`, Workbench's saved history, or a transcript |
| 4 | **Compromise the running application** | 🟠 Hard | The app must be able to decrypt, so anything that executes code inside it reads everything |
| 5 | **Read process memory** | 🟡 Harder | Admin or debug privileges on the host |
| 6 | **Crash dump / swap / hibernation file** | 🟡 Harder | Disk forensics |
| 7 | **Break AES-256** | ⚪ Impossible | 2^256 attempts |

Notice the shape of that table: **the hardest route is the one nobody takes, and
the easiest four are all just "read a file".**

### What that means in practice

Encryption at rest turns **"they stole the database"** into **"they stole some
noise."** That is a genuine, valuable win, and it is exactly what it is for:

- a stolen or lost backup
- a discarded, resold or improperly wiped disk
- a copied database file
- a misconfigured share or an over-permissive S3 bucket
- a lost laptop
- a curious DBA or contractor with read access to MySQL but not to the app server

In every one of those, the attacker gets ciphertext and nothing else. Proven by
running `npm run db:raw` — that output *is* what they get.

### What it does not do

It does **not** protect you from someone who has database access **and** the key —
at that point they are simply a legitimate user. It does not protect a machine that
is already someone else's.

### Verified, not asserted

Someone with full legitimate database access — MySQL Workbench open, a near-root
account, the table in front of them — but **without** the encryption key sees:

```
first_name: NULL    last_name: NULL    email: NULL
```

And every one of these fails to decrypt anything: the MySQL password, the MySQL
root password, the old admin password, and a SHA-256 of any of them. Only the
correct derived key works. That is the property working exactly as intended:
**authentication credentials are useless for decryption, and that separation is
the entire point.**

---

## 14. What is explicitly NOT protected

Stated plainly, because a security document that only lists strengths is
marketing.

| Gap | Detail |
|---|---|
| **The key sits next to the data** | `ENCRYPTION_KEY` is in `.env` on the same machine as the database. Anyone who reads that file has both. A production system keeps the key in a dedicated service (AWS KMS, Azure Key Vault, HashiCorp Vault) so the application can request decryption without ever holding the key on disk |
| **No HTTPS on localhost** | Encryption at rest does nothing for data in transit. The session cookie only gets its `Secure` flag when `NODE_ENV=production` |
| **A compromised app decrypts everything** | Unavoidable: it must be able to read the data to function |
| **The blind index leaks equality** | You can tell two rows share an email without knowing what it is |
| **MySQL-side decryption is unauthenticated** | `AES_DECRYPT` cannot check the HMAC, so a SQL query would return plaintext from a tampered row |
| **No audit log of decryption** | Nothing records who ran `db:show` or a Workbench query, or when |
| **No virus scanning** | Uploaded files are not scanned. You are storing executables-in-waiting submitted by strangers — though note that only authorised users can submit at all |
| **`backups/` may hold plaintext** | A dump taken before the migration is in the clear. Git-ignored, but present on disk |
| **No key escrow** | Lose `ENCRYPTION_KEY` and the data is gone permanently. There is no recovery, by design |

### Two things that are *not* gaps, because they were removed

- **There is no admin panel.** The dashboard that listed candidates, decrypted
  their details, served downloads and exported a CSV has been deleted — routes,
  HTML, CSS and JavaScript. Not protected: deleted. A route that exists can be
  reached by a middleware mistake or a careless refactor; code that does not exist
  cannot.
- **No web endpoint returns decrypted data.** That follows, and it removed the
  single largest exfiltration surface — the CSV export decrypted every candidate in
  one request. Reading now happens only through local tools that require the key.

Five tests assert every admin URL is 404 **even with a valid session**, that no
admin file remains on disk, and that no source file mounts an admin router — so the
removal cannot be quietly undone.

---

## 15. Test coverage

```bash
npm run test:e2e     # 92 tests, needs the server running
npm run test:auth    # 60 tests, needs neither a server nor an email provider
```

**152 tests. Real server, real MySQL, real files, real login flow — nothing
mocked.**

### The 19 encryption tests prove

- The plaintext email appears **nowhere** in the stored bytes — not the address,
  not even the domain
- The same value encrypts to different ciphertext each time, with a fresh IV
- The blind index is deterministic, normalises case/whitespace/invisible
  characters, is keyed rather than a plain hash, and is unreproducible without the
  key
- An empty allowlist authorises nobody (fails **closed**, never open)
- Every row carries a valid MAC
- Tampering with a row is detected, and the tampered value does not silently
  decrypt back to the original
- The file on disk has no PDF/DOCX signature left
- Encrypted files are larger by exactly 55–70 bytes, ciphertext a multiple of 16
- A tampered file is refused; a truncated file is detected
- The wrong key recovers nothing, and is rejected outright for files
- MySQL decrypts what Node encrypted, Unicode included
- MySQL with the *wrong* block mode recovers nothing
- All seven HKDF sub-keys are distinct
- A stored file is recoverable byte-for-byte through the real recovery path

### The 60 auth tests

They cover the parts that carry the security argument, not just the happy path:

- codes are uniformly distributed across the full range (a modulo-biased generator
  fails this) and keep their leading zeros
- the attempt cap **destroys** the code — afterwards even the correct one fails
- a code is single-use, and requesting again invalidates the previous one
- a code is bound to one address *and* one browser
- a wrong challenge id does **not** burn an attempt, so nobody can lock a real user
  out without knowing the code
- an expired code is refused — tested by moving the clock, not by sleeping
- the plaintext code appears nowhere reachable in the module
- an unauthorised address receives a byte-identical response
- a **correct code for an unauthorised address still cannot sign in**
- the console fallback refuses to run in production, verified by spawning a real
  process with `NODE_ENV=production`

Each assertion names the outcome it expects rather than merely checking that
something failed. That is not pedantry: a test asserting only "it failed" passes
even when it failed for an entirely unrelated reason, which is how a security test
quietly stops testing anything. Two real bugs were caught here precisely because
the assertions were specific — a dead `EXPIRED` code path in `otp.js`, and a
garbage-input test that silently stopped testing after the attempt cap fired.

### The login flow is tested over HTTP too

`e2e-test.js` section 5 walks the real thing: request a code, read it from the dev
log, submit it, receive a session, then use that session to fetch the form. A gate
you can only open by forging the key is not a gate anyone has proved works.

---

## 16. Before this faces the internet

| Change | Why |
|---|---|
| **HTTPS**, via nginx/Caddy with a Let's Encrypt certificate | Encryption at rest does nothing in transit. The session cookie needs `Secure` |
| **Configure SMTP** | Mandatory - the console fallback refuses to start in production, because codes in a log file mean anyone who can read it can sign in |
| **`NODE_ENV=production`** | Adds the `Secure` cookie flag; stops error responses including internal detail |
| **Move the key to a managed service** | KMS / Key Vault / Vault. Removes routes 1 and 5 from the threat table entirely, and gives you an audit log and revocation |
| **Consider envelope encryption** | A key-encryption key that never leaves the KMS, wrapping a data key. Rotating the KEK then requires no re-encryption of data at all |
| **Delete pre-migration plaintext backups** | Route 2 in the threat table. Highest-value single action |
| **Back up the key separately from the data** | Both in one place means one breach loses everything, and one lost drive loses everything |
| **Virus scanning** (ClamAV is free) | You are storing files submitted by other people |
| **A data-retention policy** | CVs are personal data. Keeping them indefinitely is itself a problem under GDPR-style rules |
| **Audit logging** | Record who decrypted what, and when |

---

## 17. Read the code

Two files hold everything security-critical, deliberately — auditing means reading
two files rather than tracing calls across ten:

| File | What it holds |
|---|---|
| [`src/crypto.js`](src/crypto.js) | Every encryption, HMAC, blind index and key-derivation operation. Nothing else in the codebase calls Node's crypto module for encryption |
| [`src/auth.js`](src/auth.js) | Every authentication decision: the login flow, the allowlist check, session signing, cookie policy |
| [`src/otp.js`](src/otp.js) | Login code generation, hashing, expiry and the attempt cap - with the brute-force arithmetic written out |

Supporting:

| File | What it holds |
|---|---|
| [`db/01_schema.sql`](db/01_schema.sql) | The encrypted schema, commented line by line, including why every column is the type and size it is |
| [`db/03_decrypt_at_db_level.sql`](db/03_decrypt_at_db_level.sql) | Decrypting from SQL, with all four traps documented |
| [`src/storage.js`](src/storage.js) | Encrypted disk writes, filename generation, path-traversal guards |
| [`scripts/rotate-key.js`](scripts/rotate-key.js) | Key rotation, with its safety ordering explained |
| [`docs/CV-Collector-Guide.docx`](docs/CV-Collector-Guide.docx) | Chapter 5 is the full encryption walkthrough for a reader new to databases |
