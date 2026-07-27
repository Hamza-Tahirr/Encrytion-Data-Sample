# Email login: how it works, and how to send real email

You type your email address, a six-digit code arrives, you type it in. No
password, no Google account, no external identity provider.

**It already works.** With no SMTP configured, the code is printed in the terminal
running `npm start` and appended to `logs/login-codes.log`. You can use the whole
application right now. Setting up real email is optional and takes about five
minutes.

---

## Signing in today, with no setup at all

1. `npm start`
2. Open <http://localhost:3000/> — you land on the login page
3. Type your authorised address, click **Send me a code**
4. Look at the terminal:

```
  ================================================================
  LOGIN CODE (no SMTP configured - this is the development fallback)
  ================================================================
    to      : you@example.com
    CODE    : 418322
    expires : 10 minutes
  ================================================================
```

5. Type `418322` — you are in.

The login page shows a dashed notice telling you exactly this, so a first-time
user is never left waiting for an email that is not coming.

> ### ⚠️ The fallback refuses to run in production
>
> Login codes in a log file means anyone who can read that file can sign in. So
> with `NODE_ENV=production` and no SMTP, the server **will not start** — it
> raises an error explaining why rather than quietly printing codes on a live
> host.
>
> A convenience that fails safe is a convenience. One that fails open is a
> vulnerability with a friendly name.

`logs/` is git-ignored.

---

## Who can sign in

The authorised address is **not stored anywhere in plaintext**. `.env` holds a
keyed HMAC of it, so reading the file, the repository, or the whole disk tells you
nothing about who is allowed in.

```bash
npm run authorize -- someone@example.com          # generate an entry
npm run authorize -- --check someone@example.com  # is this address allowed?
npm run authorize -- --list                       # how many entries exist
```

`--list` deliberately cannot show the addresses — the hash is one-way, which is
the point. To test a specific one, use `--check`.

**An empty `AUTHORIZED_USERS` authorises nobody.** It fails *closed*; it never
means "allow everyone".

**Removing access is immediate.** Delete the entry and restart. The allowlist is
re-checked on *every request*, not just at login, so an existing session stops
working within one request rather than lingering for hours.

**To sign everyone out at once**, increment `SESSION_EPOCH` in `.env`. Every
existing session token becomes invalid instantly.

> ### ⚠️ Rotating the encryption key breaks the allowlist
>
> The authorisation hashes are keyed from a sub-key of `ENCRYPTION_KEY`. Rotate
> that key and **every entry stops matching** — `npm run key:rotate` cannot fix
> it, because it has no way of knowing which addresses the hashes came from.
>
> The symptom is unmistakable: nobody can sign in, and every attempt logs
> `LOGIN DENIED` for an address that used to work. Re-run
> `npm run authorize --` for each person.

---

## Sending real email

Fill in five values in [`.env`](.env) and restart. Pick a provider below.

### Gmail

Gmail will **not** accept your normal password. You need an *app password*, which
requires 2-Step Verification on the account.

1. <https://myaccount.google.com/security> → turn on **2-Step Verification**
2. <https://myaccount.google.com/apppasswords> → create one, name it `CV Collector`
3. Copy the 16-character password (Google shows it once, with spaces — remove them)

```dotenv
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASSWORD=abcdefghijklmnop
SMTP_FROM=you@gmail.com
```

Gmail's free tier allows around 500 messages a day. Ample for login codes.

### Mailtrap — best for testing

Catches everything in a web inbox instead of delivering it, so you can watch the
emails without sending anything to a real address.

<https://mailtrap.io> → free account → **Email Testing → Inboxes → SMTP Settings**

```dotenv
SMTP_HOST=sandbox.smtp.mailtrap.io
SMTP_PORT=2525
SMTP_USER=<from mailtrap>
SMTP_PASSWORD=<from mailtrap>
SMTP_FROM=no-reply@cv-collector.local
```

### SendGrid / Brevo / Mailgun

All the same shape. The username is literally `apikey` for SendGrid:

```dotenv
SMTP_HOST=smtp.sendgrid.net
SMTP_PORT=587
SMTP_USER=apikey
SMTP_PASSWORD=<your API key>
SMTP_FROM=verified-sender@yourdomain.com
```

The `From` address usually has to be one the provider has verified — an
unverified sender is the most common cause of silently rejected mail.

---

## Confirming it works

The startup banner tells you before you try:

```
  login          : 6-digit email code, 1 authorised address
  email          : SMTP smtp.gmail.com:587 - connected
```

The connection is checked **at startup**, not on the first login. A wrong password
or a blocked port otherwise shows up as a code that silently never arrives, which
is a miserable thing to debug from the browser side.

If it fails you get the reason:

```
  email          : SMTP smtp.gmail.com:587 - FAILED (Invalid login: 535-5.7.8 ...)
```

---

## What actually protects a six-digit code

Not its secrecy. A million possibilities is nothing — a laptop tries all of them
in under a second. **Three limits** do the work:

| Limit | Default | Why |
|---|---|---|
| Attempts per code | **5** | On the fifth wrong guess the code is *destroyed*, not just rejected. Without this, guessing is unlimited |
| Lifetime | **10 minutes** | A code that lived for a day would give an attacker a day of guessing |
| Code requests per IP | **5 per 15 min** | Stops an attacker simply asking for a fresh code each time they burn through five guesses |

Work the numbers, because this is the whole security argument:

```
1,000,000 codes / 5 attempts each   =  200,000 codes needed
at 5 code requests per 15 minutes   =  600,000 minutes
                                    =  about 1.1 YEARS of continuous attack
                                       for one expected success
```

And every request is logged. **Loosen any one of the three and redo that sum
before you do** — drop the attempt cap alone and it collapses to seconds.

Tunable in `.env`:

```dotenv
OTP_TTL_MINUTES=10
OTP_MAX_ATTEMPTS=5
OTP_RESEND_COOLDOWN_SECONDS=60
OTP_MAX_REQUESTS_PER_WINDOW=5
OTP_REQUEST_WINDOW_MINUTES=15
```

### Other properties worth knowing

- **The code is never stored in plaintext.** Only a keyed HMAC of it, bound to the
  email address. A memory dump or a future database-backed version yields hashes,
  not usable codes.
- **Single use.** Verified once, deleted.
- **Requesting again replaces the previous code**, so old codes cannot be
  accumulated to multiply an attacker's guesses.
- **Bound to the browser** that asked, via a signed `httpOnly` challenge cookie —
  so a code cannot be redeemed somewhere else.
- **The response never reveals whether an address is authorised.** Same message
  either way, and the email send is deliberately not awaited so the timing is
  identical too. Otherwise the login form would be an oracle for the allowlist.

---

## When it goes wrong

| What you see | What it means |
|---|---|
| No email, and no code in the terminal | Is the address on the allowlist? An unauthorised address gets the same on-screen message but no code — deliberately. Check with `npm run authorize -- --check <email>` |
| `SMTP ... FAILED (Invalid login)` | Wrong password. For Gmail you need an **app password**, not your account password |
| `SMTP ... FAILED (connection timeout)` | Wrong port, or your network blocks it. Use `587` with `SMTP_PORT=587`; only `465` is implicit-TLS |
| Email lands in spam | Set `SMTP_FROM` to an address the provider has verified. A mismatched sender is the usual cause |
| *"A code was just sent. You can request another in Ns"* | The per-address cooldown, so nobody can flood a real inbox with resends |
| *"Too many code requests from this network"* | The per-IP rate limit — the one the brute-force maths depends on |
| *"Too many incorrect attempts"* | Five wrong guesses. The code is destroyed; request a new one |
| *"No pending code for this browser"* | The ten minutes elapsed, or cookies are blocked. Start again |
| *"No accounts are authorised"* | `AUTHORIZED_USERS` is empty. It fails **closed** |
| Server refuses to start, mentions production | `NODE_ENV=production` with no SMTP. Configure SMTP or run in development |

Two commands that answer most questions:

```bash
curl http://localhost:3000/auth/status    # method, whether email is configured, how many accounts
npm run test:auth                         # 60 tests over the whole auth layer
```

---

## Before this faces the internet

| Change | Why |
|---|---|
| **HTTPS** | The session cookie only gets its `Secure` flag when `NODE_ENV=production`, and without TLS the code and the cookie travel in the clear |
| **Configure SMTP** | Mandatory — the console fallback refuses to start in production |
| **A verified sender domain, with SPF/DKIM** | Otherwise codes land in spam and users conclude the login is broken |
| **Consider a shorter TTL** | Five minutes is plenty when email delivery is fast |
| **Keep the rate limits** | They are not decoration; they are the security argument |

### The honest limitation of email codes

**A code emailed to an inbox is only as strong as that inbox.** If someone
controls the mailbox, they can sign in. There is no getting around it — that is
the trade-off of using email as the second factor.

The previous version of this project used Google Sign-In, which was stronger in
exactly this respect: Google enforced its own multi-factor auth on the account.
What was gained by moving away is no dependency on an external identity provider,
no OAuth client to register, no client secret to rotate, and it works for any
address rather than only Google accounts.

Both designs share the part that does the real work: **the hashed allowlist**.
Neither Google nor an email code decides *who may enter* — the allowlist does, and
it is re-checked on every single request.
