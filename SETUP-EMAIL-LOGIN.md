# Email-code login setup

An authorised operator signs in with a six-digit, single-use code. There is no
application password and no external identity-provider registration.

In development, SMTP is optional: the code is printed in the server console and
an encrypted copy is appended to `logs/login-codes.enc`. In production, SMTP is
mandatory because anyone watching the live console could use a printed code.

## Authorise an address

`AUTHORIZED_USERS` does not store allowlisted addresses in plaintext. It stores
a keyed HMAC derived from the current `ENCRYPTION_KEY`.

Generate an entry:

```powershell
npm run authorize -- someone@example.com
```

Copy the printed `AUTHORIZED_USERS=...` line into `.env`, then restart the
server. If entries already exist, the command prints a combined comma-separated
line that preserves them.

Useful checks:

```powershell
npm run authorize -- --check someone@example.com
npm run authorize -- --list
```

`--list` can show only the HMACs and count. The original addresses are not
recoverable from the configuration. An empty or malformed `AUTHORIZED_USERS`
list authorises nobody.

The allowlist is checked again before a session is issued and on every
authenticated request. Removing an entry and restarting prevents that address's
existing session from passing its next request. Increment `SESSION_EPOCH` in
`.env` to invalidate every existing session at once.

Do not change `ENCRYPTION_KEY` to revoke a user. Key rotation is intentionally
disabled because the key also protects all stored data, audit history, login
state and backups. Use:

```powershell
npm run key:rotate -- --help
```

for the fail-closed safety explanation.

`TEST_ALLOWED_EMAIL` is an optional test convenience, not part of the allowlist
design. It is a plaintext address. Prefer the synthetic
`npm run test:e2e:isolated` flow; if the variable is used for a direct local test
or `mail:test`, remove it from deployed configuration afterwards.

## Development login without SMTP

1. Make sure the address is allowlisted.
2. Start the application:

   ```powershell
   npm start
   ```

3. Open <http://localhost:3000/>, enter the address and request a code.
4. Read the six-digit code in the terminal running the server.
5. Enter it in the browser.

The terminal output deliberately does not print the email address; the actor is
kept in encrypted audit fields. The code itself must be visible there for the
development fallback to be usable.

The same record is stored on disk as:

```text
logs/login-codes.enc
```

This is not a text log. It is a sequence of length-framed `CVENC` records. Each
record encrypts the recipient, code and expiry metadata with a fresh IV and has
its own HMAC. Reading the file without `ENCRYPTION_KEY` does not reveal the
address or code, and the application verifies each frame before decrypting it.

The former plaintext `logs/login-codes.log` has been removed. Ordinary deletion
does not guarantee forensic erasure from SSD free space, snapshots, backup
agents or external copies; use storage-specific sanitization if that guarantee
is required.

Even though the disk log is encrypted, the live console code remains sensitive.
Anyone who can watch it can sign in. Therefore:

- the fallback is for local development only;
- `logs/` is git-ignored;
- `NODE_ENV=production` with no SMTP makes startup fail before the HTTP port
  opens.

## Configure SMTP

Set these values in the git-ignored `.env` and restart:

```dotenv
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=your-smtp-user
SMTP_PASSWORD=your-smtp-secret
SMTP_FROM=verified-sender@example.com
```

`SMTP_HOST` enables SMTP mode. A relay may leave `SMTP_USER` and
`SMTP_PASSWORD` blank only if its policy permits unauthenticated delivery. Port
`465` uses implicit TLS; every other configured port requires a successful
STARTTLS upgrade with TLS 1.2 or newer. A server that cannot upgrade is refused.

The sender normally must be the authenticated mailbox or a sender/domain already
verified with the provider.

### Gmail or Google Workspace

Do not put the normal account password in `SMTP_PASSWORD`. For accounts that
support it, enable two-step verification and create an app password, then remove
the display spaces:

```dotenv
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@example.com
SMTP_PASSWORD=<app-password>
SMTP_FROM=you@example.com
```

Workspace administrators may restrict app passwords or SMTP access. Follow the
current policy for the account rather than weakening it.

### Mailtrap or another test inbox

Use the host, port, username and password shown by the provider's SMTP settings:

```dotenv
SMTP_HOST=sandbox.smtp.mailtrap.io
SMTP_PORT=2525
SMTP_USER=<provider-user>
SMTP_PASSWORD=<provider-password>
SMTP_FROM=no-reply@cv-collector.local
```

A test inbox accepts messages without delivering them to a real recipient,
which is useful while checking templates and routing.

### SendGrid, Brevo, Mailgun or another relay

The configuration shape is the same:

```dotenv
SMTP_HOST=smtp.provider.example
SMTP_PORT=587
SMTP_USER=<provider-user-or-apikey>
SMTP_PASSWORD=<provider-secret>
SMTP_FROM=verified-sender@example.com
```

Provider-specific usernames, sender verification and authentication policies can
change; use the current values from that provider's SMTP dashboard.

## Verify SMTP

At startup the application checks the SMTP connection and prints either a
connected or failed status. That proves the network/TLS/authentication path, but
not that a recipient accepts a message.

Send a real test message:

```powershell
npm run mail:test -- recipient@example.com
```

Or set `TEST_ALLOWED_EMAIL` in `.env` and run:

```powershell
npm run mail:test
```

The test message contains no login code and does not consume an OTP request or
start the resend cooldown. It does cause an external email delivery, so use a
recipient you control.

If SMTP delivery fails after a real code request, the browser response is not
made into an allowlist oracle: delivery runs asynchronously. The failure is
reported without printing the recipient in plaintext and a separate encrypted
audit event is attempted with the detailed provider error.

## What protects a six-digit code

A six-digit namespace has only one million values, so secrecy alone is not the
security argument. The defaults combine:

| Control | Default | Effect |
|---|---:|---|
| Attempts per challenge | 5 | The fifth wrong attempt destroys the challenge |
| Lifetime | 10 minutes | A stale code is rejected |
| Requests per IP | 5 per 15 minutes | Limits acquisition of fresh challenges |
| Per-address resend cooldown | 60 seconds | Prevents inbox flooding |
| Single use | Yes | Successful verification removes the challenge |
| Browser binding | Yes | A signed challenge cookie is required |

The rough online-guessing calculation is:

```text
1,000,000 possible codes / 5 guesses per challenge = 200,000 challenges
200,000 challenges / 5 requests per 15 minutes     = 600,000 minutes
                                                        about 1.1 years
```

This is an expected-time simplification and assumes the configured limits remain
effective for the attack source. Do not loosen the controls without revisiting
the model.

Challenges, cooldowns and the default Express rate-limit state are in this Node
process's memory. A restart clears them, and multiple replicas do not share them;
verification can also fail if a load balancer sends it to a different replica.
For multi-instance/internet deployment, use a shared atomic store and a
coordinated rate limiter before relying on the arithmetic above.

Settings:

```dotenv
OTP_TTL_MINUTES=10
OTP_MAX_ATTEMPTS=5
OTP_RESEND_COOLDOWN_SECONDS=60
OTP_MAX_REQUESTS_PER_WINDOW=5
OTP_REQUEST_WINDOW_MINUTES=15
SESSION_TTL_HOURS=8
SESSION_EPOCH=1
```

Other properties:

- The pending code is stored only as an HMAC keyed with the OTP subkey.
- Requesting again replaces the previous challenge.
- The challenge cookie is signed, `httpOnly` and `SameSite=Strict`.
- The session cookie is signed and `httpOnly`; it receives `Secure` when
  `NODE_ENV=production`.
- Same-origin checks add protection for state-changing auth requests.
- The response for an authorised and unauthorised address has the same public
  shape, and email delivery is not awaited.
- A correct code is not sufficient by itself; the address must still be on the
  allowlist before a session is returned.

Email authentication is only as strong as the mailbox. Someone who controls an
authorised inbox can receive a valid code.

## Audit is part of authentication

Authentication events are written to the encrypted tamper-evident audit chain:

- code requested or denied;
- delivery failure;
- invalid, expired or locked code;
- successful or denied login;
- logout.

The actor, IP, user agent and detail are encrypted. Every entry has a row MAC and
a keyed link to the previous entry. The database head and
`logs/audit-head.json` are signed with the audit-chain subkey.

Code issuance is not returned until its audit entry and external signed head are
durable. If that fails, the pending challenge is cancelled. A successful session
cookie is not returned until `login.ok` is durable. This is the fail-closed
boundary: an audit outage cannot silently mint an unaudited login.

Logout clears the cookie even if audit persistence fails; keeping a session alive
would be the less safe outcome.

Inspect and verify:

```powershell
npm run audit:show -- --event login.ok
npm run audit:show -- --actor someone@example.com --sessions
npm run audit:verify
```

`audit:show` decrypts personal fields, so protect its output. `audit:verify` is
read-only and exits non-zero if the chain/heads do not verify or the check cannot
complete.

## Troubleshooting

| Symptom | Check |
|---|---|
| Server refuses startup and mentions production/SMTP | Production cannot use the console fallback. Configure `SMTP_HOST` and credentials |
| Server refuses startup and mentions audit integrity | Run `npm run audit:verify`; do not bypass or reset the chain |
| Login request returns audit unavailable | Restore database/checkpoint availability and verify the chain before retrying |
| No email and no console code | Confirm the address with `npm run authorize -- --check <email>` |
| Console code appears but disk file is unreadable text | Expected: `logs/login-codes.enc` is encrypted binary |
| SMTP startup status says invalid login | Check provider username/password; use an app password where required |
| SMTP connects but test mail is rejected | Verify `SMTP_FROM` and the recipient; inspect provider sender/domain policy |
| Message is accepted but not visible | Check spam/quarantine and provider delivery logs |
| "A code was just sent" | Wait for the per-address cooldown |
| "Too many code requests" | The per-IP request window is active |
| "Too many incorrect attempts" | The challenge was destroyed; request a new one |
| "No pending code for this browser" | The challenge expired, was cancelled, or the browser cookie is missing |
| Nobody can sign in | `AUTHORIZED_USERS` may be empty/malformed, or hashes were generated under a different master key |

Useful checks:

```powershell
curl http://localhost:3000/auth/status
npm run authorize -- --list
npm run test:auth
npm run audit:verify
```

## Before internet exposure

- Use HTTPS and `NODE_ENV=production`.
- Configure SMTP; never expose the development console fallback.
- Use a verified sender/domain and appropriate SPF, DKIM and DMARC policy.
- Protect `.env` and keep `.env.admin` outside the web process.
- Keep rate limits and monitor `login.code_locked`, `login.denied` and delivery
  failures.
- Schedule audit verification and send failures to an independently protected
  monitoring destination.
- Use a shared OTP/rate-limit store before running multiple app replicas.
- Store the master key in a managed secret/KMS boundary where practical.
- Back up with encrypted `.cvbak` archives, test restores, copy them off-device
  or to immutable storage, and keep the key separate.
