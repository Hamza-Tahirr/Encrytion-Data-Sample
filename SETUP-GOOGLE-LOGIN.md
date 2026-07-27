# Enabling Google Sign-In

Everything in the application is built and tested. The one part that cannot be
done for you is registering an OAuth client with Google — it requires **your**
Google account, and Google shows the resulting client secret exactly once, to
you.

It takes about five minutes.

---

## Why this step exists at all

Google will only hand out identity tokens to applications it knows about. So you
have to tell Google:

- **who is asking** → produces a *client ID* and a *client secret*
- **where to send the user back** → the *authorized redirect URI*

Without those two values the app cannot start the flow, which is why
`http://localhost:3000/login` currently shows a *"not configured"* notice.

**Note that this gates the whole application, not just an admin area.** The CV
form is behind the login too, so until this is done nothing past the login page is
reachable - including by you.

---

## Step 1 — Open the Google Cloud Console

<https://console.cloud.google.com/>

Sign in with the Google account that should own this app.

At the top of the page there is a **project selector**. Either pick an existing
project or click **New Project**, name it something like `cv-collector`, and
create it. Make sure the selector shows your project before continuing —
everything below applies to the *selected* project, and configuring the wrong one
is the most common way to lose twenty minutes here.

---

## Step 2 — Configure the OAuth consent screen

Left menu: **APIs & Services → OAuth consent screen**

### If your domain is a Google Workspace domain

Choose **Internal**.

This is the better option by a wide margin: only accounts inside your
organisation can even attempt to sign in, so Google enforces a boundary *before*
our allowlist is consulted. It also skips verification entirely.

### Otherwise

Choose **External**, then click **Create**.

Fill in:

| Field | Value |
|---|---|
| App name | `CV Collector` |
| User support email | your own address |
| Developer contact email | your own address |

Leave logo, domains and links empty. Click **Save and Continue**.

**Scopes:** click **Add or Remove Scopes** and select these three, nothing more:

```
openid
.../auth/userinfo.email
.../auth/userinfo.profile
```

That is the minimum needed to learn who someone is. Asking for more is both a
privacy problem and something users notice and refuse.

**Test users:** while the app's publishing status is *Testing*, only listed
accounts can sign in. Add:

```
your.name@your-company.com        <- the address you want to authorise
```

> **Note the belt-and-braces here.** Google's test-user list and our
> `AUTHORIZED_USERS` allowlist are two independent gates, and both must pass.
> Leaving the app in *Testing* is genuinely useful for a private admin tool — the
> 100-user cap is irrelevant and you avoid Google's verification review.

---

## Step 3 — Create the OAuth client

Left menu: **APIs & Services → Credentials**

Click **+ Create Credentials → OAuth client ID**

| Field | Value |
|---|---|
| Application type | **Web application** |
| Name | `CV Collector local` |

Under **Authorized redirect URIs**, click **+ Add URI** and paste this
**exactly**:

```
http://localhost:3000/auth/google/callback
```

> ### ⚠️ This is where nearly everyone gets stuck
>
> Google compares the redirect URI **character for character**. Any of these
> will be rejected with `Error 400: redirect_uri_mismatch`:
>
> | Wrong | Why |
> |---|---|
> | `http://localhost:3000/auth/google/callback/` | trailing slash |
> | `https://localhost:3000/...` | `https`, but we serve `http` locally |
> | `http://127.0.0.1:3000/...` | Google treats this as a different host from `localhost` |
> | `http://localhost:3001/...` | wrong port |
> | `http://localhost:3000/auth/callback` | wrong path |
>
> It must match `GOOGLE_REDIRECT_URI` in `.env`, which is already set to the
> correct value. If you change `PORT`, change both.
>
> You do **not** need an "Authorized JavaScript origin" — we never call Google
> from the browser.

Click **Create**. A dialog shows your **Client ID** and **Client secret**.

**Copy both now.** The secret is shown once. If you lose it you can generate a
replacement from the same screen, but you cannot view the original again.

---

## Step 4 — Put them in `.env`

Open [`.env`](.env) and fill in the two empty values:

```dotenv
GOOGLE_CLIENT_ID=123456789-abcdefg.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-xxxxxxxxxxxxxxxxxxxx
GOOGLE_REDIRECT_URI=http://localhost:3000/auth/google/callback
```

`.env` is git-ignored, so the secret will not reach GitHub — but check
`git status` before you push anyway. Every time.

---

## Step 5 — Restart and sign in

```bash
npm start
```

The startup banner should now read:

```
  admin panel    : REMOVED - no web endpoint returns decrypted data
  login          : Google Sign-In, 1 authorised account
```

Then open <http://localhost:3000/login> and click **Continue with Google**.

Pick the address you authorised and you land on the CV form. Pick any other
account and you get *"That Google account is not authorised"* — and the refusal
appears in the server log:

```
[auth] 2026-07-27T...  LOGIN DENIED   someone.else@gmail.com  - not on the allowlist
```

---

## Managing who can sign in

The authorised address is **not stored anywhere in plaintext**. `.env` holds a
keyed HMAC of it, so reading the file, the repository, or the whole disk tells you
nothing about who is allowed in.

```bash
npm run authorize -- someone@example.com        # generate an entry
npm run authorize -- --check someone@example.com # is this address allowed?
npm run authorize -- --list                      # how many entries exist
```

`--list` deliberately cannot show the addresses. The hash is one-way; that is the
whole point. To test a specific address, use `--check`.

**Removing access** is immediate: delete the entry from `AUTHORIZED_USERS` and
restart. The allowlist is re-checked on *every request*, not just at login, so an
existing session stops working within one request rather than lingering for hours.

**To sign everyone out at once**, increment `SESSION_EPOCH` in `.env`. Every
existing session token becomes invalid instantly — the mass-revocation switch for
stateless sessions.

---

## ⚠️ If you rotate the encryption key, redo the allowlist

The authorisation hashes are keyed with a sub-key derived from
`ENCRYPTION_KEY`. Change or rotate that key and **every entry in
`AUTHORIZED_USERS` stops matching**, because the hashes were computed with the old
key. `npm run key:rotate` cannot fix this — it has no way of knowing which
addresses the hashes came from.

The symptom is unmistakable: nobody can sign in, and every attempt logs
`LOGIN DENIED` for an address that used to work.

The fix is to re-run `npm run authorize --` for each authorised person and replace
the values.

---

## When it goes wrong

| What you see | What it means |
|---|---|
| `Error 400: redirect_uri_mismatch` | The URI in the Console does not match `.env` exactly. Compare them character by character — see the table in Step 3. |
| `Error 401: invalid_client` | `GOOGLE_CLIENT_ID` or `GOOGLE_CLIENT_SECRET` is wrong, or has a stray space, or belongs to a different project. |
| `Access blocked: this app is not verified` | Publishing status is *Testing* and the account is not in the test-user list. Add it in Step 2, or use **Internal** if you have Workspace. |
| Login page says *"not configured"* | The two `.env` values are still empty, or the server was not restarted. |
| Login page says *"No accounts are authorised"* | `AUTHORIZED_USERS` is empty. It **fails closed** — an empty list authorises nobody, never everybody. |
| *"That Google account is not authorised"* | The flow worked perfectly; the account is simply not on the allowlist. Check with `npm run authorize -- --check <email>`. |
| Redirected back to `/login` with no message | Look at the server terminal. The real reason is logged there — state mismatch, bad signature, expired token. The browser deliberately gets only a generic code, because detailed auth errors tell an attacker exactly how far they got. |
| `No pending login found` | The attempt took longer than 2 minutes, or cookies are blocked. Start again from `/login`. |

Two commands that answer most questions:

```bash
curl http://localhost:3000/auth/status    # is Google configured? how many accounts?
npm run test:auth                         # 52 tests over the whole auth layer
```

---

## Going to production

| Change | Why |
|---|---|
| Register the real `https://` redirect URI | The local `http://localhost` one will not work from a deployed host. |
| Set `NODE_ENV=production` | This is what adds the `Secure` flag to the session cookie. Without it the cookie travels over plain HTTP. |
| Serve over HTTPS | The session cookie and every downloaded CV are in the clear otherwise. Encryption at rest does nothing for data in transit. |
| Use a separate OAuth client for production | So revoking or rotating the local one cannot take the live site down. |
| Consider **Internal** consent | If your domain is Workspace, this is the strongest single improvement available: Google refuses outside accounts before our code is even reached. |

---

## What this does and does not achieve

**It does:**

- Remove passwords from the application entirely — nothing to phish, nothing
  reused from another breach, nothing for us to store badly. Google handles
  multi-factor auth.
- Restrict access to one specific verified Google account.
- Make the authorised address unreadable in the code, the config, and the
  repository.
- Attribute every action to a person. A shared password could never tell you who
  downloaded which CV; the log now records it.
- Revoke access within one request.

**It does not:**

- Stop someone who can **edit `.env`** from adding their own address. Nothing can
  — whoever controls the deployment controls the application. What it does is make
  the existing address unreadable and every attempt visible in the log, so the
  change leaves a trace.
- Protect against a compromised server. If someone can run code inside the app,
  they are already past every gate.

That is the honest boundary. Authentication decides *who gets in*; it cannot
defend a machine that is already someone else's.
