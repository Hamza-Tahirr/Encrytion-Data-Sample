/**
 * scripts/auth-test.js
 * ---------------------------------------------------------------------------
 *   npm run test:auth
 *
 * Tests the authentication layer directly, without needing the web server or a
 * real Google account.
 *
 * ===========================================================================
 *  HOW IT TESTS ID TOKEN VERIFICATION WITHOUT GOOGLE
 * ===========================================================================
 * It becomes Google.
 *
 *   1. Generate an RSA keypair here, in the test.
 *   2. Serve the public half as a JWKS from a throwaway local HTTP server.
 *   3. Point GOOGLE_JWKS_URL_OVERRIDE at it.
 *   4. Mint ID tokens signed with the private half - valid ones, and ones with
 *      exactly one thing wrong each.
 *   5. Assert that verifyGoogleIdToken accepts the good one and rejects every
 *      bad one, for the right reason.
 *
 * The code under test is unchanged - the ONLY difference from production is
 * which URL the key set comes from. There is no test-only branch inside
 * verifyGoogleIdToken, so what passes here is what runs live. A test that
 * exercises a special code path proves much less than it appears to.
 *
 * Each rejection below corresponds to a real, documented attack. Comment out any
 * one check in auth.js and exactly one test here should fail - that is what makes
 * these tests worth having rather than decoration.
 */

'use strict';

/* ---------------------------------------------------------------------------
 * The environment MUST be set before src/config is required, because config
 * reads process.env once, at module load, and freezes the result. Requiring it
 * first and mutating env afterwards would silently have no effect - a genuinely
 * confusing hour to debug.
 * ------------------------------------------------------------------------ */
const http = require('node:http');
const crypto = require('node:crypto');

const TEST_CLIENT_ID = 'test-client-id.apps.googleusercontent.com';
const JWKS_PORT = 39217; // unlikely to collide with anything

process.env.GOOGLE_CLIENT_ID = TEST_CLIENT_ID;
process.env.GOOGLE_CLIENT_SECRET = 'test-client-secret';
process.env.GOOGLE_JWKS_URL_OVERRIDE = `http://127.0.0.1:${JWKS_PORT}/certs`;

const config = require('../src/config');
const cryptoModule = require('../src/crypto');
const auth = require('../src/auth');

const keys = config.encryption.keys;

/**
 * The address the server is configured to authorise.
 *
 * Read from .env, NOT hard-coded in this file. `.env` holds only an HMAC of the
 * address in AUTHORIZED_USERS - the entire point being that it is not
 * discoverable in the repository - and the test cannot reverse a one-way HMAC, so
 * it has to be told.
 *
 * Writing the literal here would have quietly undone the design this suite exists
 * to verify. Worth remembering generally: a test that needs a secret is a place
 * where secrets leak.
 *
 * config is required first (above) so dotenv has populated process.env.
 */
const ALLOWED_EMAIL = (process.env.TEST_ALLOWED_EMAIL || '').trim();

/** Domain half of an address, for assertions that must not contain a literal. */
const domainOf = (address) => String(address).split('@')[1] || '';

if (!ALLOWED_EMAIL || !ALLOWED_EMAIL.includes('@')) {
  console.error(
    '\nTEST_ALLOWED_EMAIL is not set in .env.\n' +
      'The suite needs to know which address the server treats as authorised.\n' +
      'It cannot work that out on its own - AUTHORIZED_USERS holds a one-way HMAC.\n' +
      '\n  Add to .env:  TEST_ALLOWED_EMAIL=the.address@you.authorised\n'
  );
  process.exit(1);
}

/* ===========================================================================
 * Tiny harness
 * ======================================================================== */
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

const results = { passed: 0, failed: 0, failures: [] };

function section(title) {
  console.log(`\n${BOLD}--- ${title} ---${RESET}`);
}

async function test(description, fn) {
  try {
    await fn();
    results.passed += 1;
    console.log(`  ${GREEN}PASS${RESET}  ${description}`);
  } catch (err) {
    results.failed += 1;
    results.failures.push({ description, message: err.message });
    console.log(`  ${RED}FAIL${RESET}  ${description}`);
    console.log(`        ${RED}${err.message}${RESET}`);
  }
}

function assertTrue(condition, label) {
  if (!condition) throw new Error(label);
}

function assertEqual(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

/**
 * Assert that a promise rejects, and that the message mentions `needle`.
 *
 * Checking the MESSAGE matters as much as checking that it threw. A test that
 * only asserts "it failed" passes even when it failed for a completely unrelated
 * reason - a typo in the test itself, for instance - which is how a security
 * test quietly stops testing anything.
 */
async function assertRejects(promise, needle, label) {
  let threw = false;
  let message = '';
  try {
    await promise;
  } catch (err) {
    threw = true;
    message = err.message;
  }
  if (!threw) throw new Error(`${label}: expected it to be REJECTED, but it was accepted`);
  if (needle && !message.toLowerCase().includes(needle.toLowerCase())) {
    throw new Error(`${label}: rejected, but for the wrong reason - "${message}"`);
  }
}

/* ===========================================================================
 * Our stand-in for Google
 * ======================================================================== */

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
});
const KID = 'test-key-1';

/* A SECOND keypair, used for one test: a token signed by a key that is not in
 * the published set. That is the "attacker signs their own token" case. */
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function buildJwks() {
  const jwk = publicKey.export({ format: 'jwk' });
  return { keys: [{ ...jwk, kid: KID, use: 'sig', alg: 'RS256' }] };
}

let jwksServer = null;
let jwksRequestCount = 0;

function startJwksServer() {
  return new Promise((resolve) => {
    jwksServer = http.createServer((req, res) => {
      jwksRequestCount += 1;
      res.writeHead(200, {
        'Content-Type': 'application/json',
        // A short max-age so the caching test can observe it without waiting.
        'Cache-Control': 'public, max-age=300',
      });
      res.end(JSON.stringify(buildJwks()));
    });
    jwksServer.listen(JWKS_PORT, '127.0.0.1', resolve);
  });
}

const b64u = (input) => Buffer.from(input).toString('base64url');

/**
 * Mint an ID token. Every part is overridable so each test can break exactly one
 * thing and leave everything else valid - which is what makes a failure
 * attributable to the check it is meant to exercise.
 */
function mintIdToken({
  alg = 'RS256',
  kid = KID,
  iss = 'https://accounts.google.com',
  aud = TEST_CLIENT_ID,
  email = ALLOWED_EMAIL,
  /* A separate flag rather than `email: undefined`.
   *
   * A destructuring default fires when the value is `undefined`, so passing
   * `{ email: undefined }` silently restores the default and the token still
   * contains an email - which made the "no email" test pass vacuously. Worth
   * remembering whenever a test needs to assert the ABSENCE of something. */
  omitEmail = false,
  emailVerified = true,
  nonce = undefined,
  expOffset = 3600,
  iatOffset = 0,
  signingKey = privateKey,
  sign = true,
  extraClaims = {},
} = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, kid, typ: 'JWT' };
  const payload = {
    iss,
    aud,
    sub: '1234567890',
    ...(omitEmail ? {} : { email }),
    email_verified: emailVerified,
    name: 'Hamza Tahir',
    iat: now + iatOffset,
    exp: now + expOffset,
    ...(nonce ? { nonce } : {}),
    ...extraClaims,
  };

  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;

  if (!sign) {
    // The `alg: none` case - a valid-looking JWT with an empty signature.
    return `${signingInput}.`;
  }

  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'ascii'), signingKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

/* ===========================================================================
 * Fake req/res, enough for the cookie helpers
 * ======================================================================== */

function fakeReq(cookieHeader) {
  return { headers: cookieHeader ? { cookie: cookieHeader } : {}, path: '/', originalUrl: '/' };
}

function fakeRes() {
  const headers = {};
  return {
    headers,
    getHeader(name) {
      return headers[name];
    },
    setHeader(name, value) {
      headers[name] = value;
    },
    /** Pull the value of one cookie out of the queued Set-Cookie header(s). */
    cookieValue(name) {
      const raw = headers['Set-Cookie'];
      if (!raw) return null;
      for (const line of [].concat(raw)) {
        const match = new RegExp(`^${name}=([^;]*)`).exec(line);
        if (match) return decodeURIComponent(match[1]);
      }
      return null;
    },
    cookieLine(name) {
      const raw = headers['Set-Cookie'];
      if (!raw) return null;
      for (const line of [].concat(raw)) {
        if (line.startsWith(`${name}=`)) return line;
      }
      return null;
    },
  };
}

/* ===========================================================================
 * THE TESTS
 * ======================================================================== */

async function run() {
  console.log(`${BOLD}Authentication layer tests${RESET}`);
  console.log(`${DIM}Mock JWKS on http://127.0.0.1:${JWKS_PORT}/certs${RESET}`);

  await startJwksServer();

  /* =====================================================================
   * 1. ID token verification - the happy path
   * ================================================================== */
  section('1. ID token verification: valid tokens');

  await test('A correctly signed, current ID token is accepted', async () => {
    const claims = await auth.verifyGoogleIdToken(mintIdToken());
    assertEqual(claims.email, ALLOWED_EMAIL, 'email');
    assertEqual(claims.email_verified, true, 'email_verified');
  });

  await test('The alternative Google issuer form is also accepted', async () => {
    // Google has historically used both "accounts.google.com" and
    // "https://accounts.google.com". Accepting only one causes intermittent,
    // maddening login failures.
    const claims = await auth.verifyGoogleIdToken(
      mintIdToken({ iss: 'accounts.google.com' })
    );
    assertEqual(claims.email, ALLOWED_EMAIL, 'email');
  });

  await test('A matching nonce is accepted', async () => {
    const nonce = cryptoModule.randomToken(32);
    const claims = await auth.verifyGoogleIdToken(mintIdToken({ nonce }), nonce);
    assertEqual(claims.nonce, nonce, 'nonce round-tripped');
  });

  await test('The key set is cached, not refetched for every token', async () => {
    const before = jwksRequestCount;
    await auth.verifyGoogleIdToken(mintIdToken());
    await auth.verifyGoogleIdToken(mintIdToken());
    await auth.verifyGoogleIdToken(mintIdToken());
    assertEqual(jwksRequestCount, before, 'no additional JWKS requests were made');
  });

  /* =====================================================================
   * 2. ID token verification - every rejection
   *
   * One defect per token. Each maps to a specific real-world attack.
   * ================================================================== */
  section('2. ID token verification: rejections');

  await test('alg:none is REJECTED (the classic JWT bypass)', async () => {
    /* Libraries that trusted the token's own `alg` field have been broken exactly
     * this way: set alg to "none", send no signature, and an unpinned verifier
     * accepts anything you like. */
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ alg: 'none', sign: false })),
      'algorithm',
      'alg:none'
    );
  });

  await test('HS256 is REJECTED (the algorithm-confusion attack)', async () => {
    /* The other half of the same family: switch RS256 to HS256 and sign with the
     * PUBLIC key - which is public. A verifier that reads the algorithm from the
     * token will happily validate it. */
    const now = Math.floor(Date.now() / 1000);
    const header = b64u(JSON.stringify({ alg: 'HS256', kid: KID, typ: 'JWT' }));
    const payload = b64u(
      JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: TEST_CLIENT_ID,
        email: ALLOWED_EMAIL,
        email_verified: true,
        iat: now,
        exp: now + 3600,
      })
    );
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const mac = crypto
      .createHmac('sha256', pubPem)
      .update(`${header}.${payload}`)
      .digest('base64url');

    await assertRejects(
      auth.verifyGoogleIdToken(`${header}.${payload}.${mac}`),
      'algorithm',
      'HS256 confusion'
    );
  });

  await test('A token signed by an UNKNOWN key is REJECTED', async () => {
    // An attacker generating their own keypair and signing their own token.
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ signingKey: other.privateKey })),
      'signature',
      'unknown signing key'
    );
  });

  await test('A TAMPERED payload is REJECTED', async () => {
    /* Take a genuinely valid token and swap the email for one on the allowlist.
     * This is the most obvious attack there is, and the signature is what stops
     * it. */
    const good = mintIdToken({ email: 'attacker@evil.com' });
    const [header, , signature] = good.split('.');
    const forgedPayload = b64u(
      JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: TEST_CLIENT_ID,
        email: ALLOWED_EMAIL, // <- the swap
        email_verified: true,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      })
    );
    await assertRejects(
      auth.verifyGoogleIdToken(`${header}.${forgedPayload}.${signature}`),
      'signature',
      'tampered payload'
    );
  });

  await test('A WRONG AUDIENCE is REJECTED', async () => {
    /* Without this check, a token minted for any other Google application would
     * be accepted here. Anyone could point their own app's sign-in at our
     * callback and walk straight in. */
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ aud: 'someone-elses-app.apps.googleusercontent.com' })),
      'different application',
      'wrong aud'
    );
  });

  await test('A WRONG ISSUER is REJECTED', async () => {
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ iss: 'https://evil-idp.example.com' })),
      'not google',
      'wrong iss'
    );
  });

  await test('An EXPIRED token is REJECTED', async () => {
    // -3600 = expired an hour ago, comfortably past the 60s skew allowance.
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ expOffset: -3600 })),
      'expired',
      'expired token'
    );
  });

  await test('A token issued in the FUTURE is REJECTED', async () => {
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ iatOffset: 7200 })),
      'future',
      'future iat'
    );
  });

  await test('email_verified:false is REJECTED', async () => {
    /* THE check that makes the allowlist mean anything. Without it, someone
     * creates a Google account claiming the authorised address, Google marks it
     * unverified because they cannot prove they own it - and we would let them
     * in anyway. */
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ emailVerified: false })),
      'not verified',
      'unverified email'
    );
  });

  await test('A token with NO email at all is REJECTED', async () => {
    /* The `openid` scope alone returns no email. If we accepted such a token the
     * allowlist check would compare against undefined - which must never be
     * allowed to match anything. */
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ omitEmail: true })),
      'no email',
      'missing email claim'
    );
  });

  await test('An EMPTY email string is REJECTED', async () => {
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ email: '' })),
      'no email',
      'empty email'
    );
  });

  await test('A MISMATCHED nonce is REJECTED (replay protection)', async () => {
    const tokenNonce = cryptoModule.randomToken(32);
    const expectedNonce = cryptoModule.randomToken(32);
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ nonce: tokenNonce }), expectedNonce),
      'nonce',
      'nonce mismatch'
    );
  });

  await test('A MISSING nonce is REJECTED when one was expected', async () => {
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken(), cryptoModule.randomToken(32)),
      'nonce',
      'absent nonce'
    );
  });

  await test('An unknown kid is REJECTED after a refetch attempt', async () => {
    const before = jwksRequestCount;
    await assertRejects(
      auth.verifyGoogleIdToken(mintIdToken({ kid: 'no-such-key' })),
      'no google signing key',
      'unknown kid'
    );
    // It must have tried to refresh - Google rotates keys, and refusing a valid
    // login just because our cache was stale would be a real outage.
    assertTrue(jwksRequestCount > before, 'a JWKS refetch was attempted');
  });

  await test('Malformed tokens are REJECTED, not crashed on', async () => {
    for (const bad of ['', 'not-a-token', 'a.b', 'a.b.c.d', '...', 'x'.repeat(5000)]) {
      await assertRejects(auth.verifyGoogleIdToken(bad), null, `garbage "${bad.slice(0, 12)}"`);
    }
    await assertRejects(auth.verifyGoogleIdToken(null), null, 'null');
    await assertRejects(auth.verifyGoogleIdToken(12345), null, 'a number');
  });

  /* =====================================================================
   * 3. The allowlist
   * ================================================================== */
  section('3. The email allowlist');

  const ALLOWED = ALLOWED_EMAIL;

  await test('The authorised address is on the allowlist', async () => {
    assertTrue(
      cryptoModule.isAllowlisted(keys, ALLOWED, config.auth.allowedHashes),
      `${ALLOWED} must be authorised`
    );
  });

  await test('Other addresses are NOT on the allowlist', async () => {
    /* Variants derived from the authorised address at runtime, so no literal
     * appears in this file. `near` is the same address with one extra character -
     * the case most likely to slip through a sloppy comparison. */
    const [localPart, domain] = ALLOWED_EMAIL.split('@');
    const near = `${localPart}x@${domain}`;
    for (const email of [
      `someone@${domain}`,
      `${localPart}@gmail.com`,
      near,
      `${localPart}@evil.com`,
      `admin@${domain}`,
      '',
    ]) {
      assertTrue(
        !cryptoModule.isAllowlisted(keys, email, config.auth.allowedHashes),
        `"${email}" must NOT be authorised`
      );
    }
  });

  await test('Case and whitespace are normalised away', async () => {
    for (const variant of [
      `  ${ALLOWED_EMAIL}  `,
      ALLOWED_EMAIL.toUpperCase(),
      ALLOWED_EMAIL.replace(/^./, (c) => c.toUpperCase()),
    ]) {
      assertTrue(
        cryptoModule.isAllowlisted(keys, variant, config.auth.allowedHashes),
        `"${variant}" must be recognised as the same address`
      );
    }
  });

  await test('An invisible character cannot slip past normalisation', async () => {
    // A zero-width space inside the address - visually identical, different bytes.
    // A zero-width space inserted before the TLD - visually identical bytes-different.
    const sneaky = ALLOWED_EMAIL.replace(/\.([^.]+)$/, '\u200b.$1');
    assertEqual(
      cryptoModule.allowlistHash(keys, sneaky),
      cryptoModule.allowlistHash(keys, ALLOWED),
      'the zero-width character is stripped before hashing'
    );
  });

  await test('The stored hash is NOT the email, and NOT a plain SHA-256 of it', async () => {
    const stored = config.auth.allowedHashes[0];
    assertTrue(!stored.includes('@'), 'the hash contains no email address');
    assertTrue(!stored.includes(domainOf(ALLOWED_EMAIL)), 'the hash contains no domain');

    /* THE point of using HMAC rather than SHA-256. A work email is guessable, so
     * a plain hash could be brute-forced from a list of likely names in seconds.
     * This must not match. */
    const plainSha = crypto.createHash('sha256').update(ALLOWED).digest('hex');
    assertTrue(stored !== plainSha, 'not a plain SHA-256 - a dictionary attack would find that');
  });

  await test('Without the key, the hash cannot be reproduced', async () => {
    const otherKeys = cryptoModule.createKeyRing(
      cryptoModule.generateMasterKey().toString('hex')
    );
    assertTrue(
      cryptoModule.allowlistHash(otherKeys, ALLOWED) !== config.auth.allowedHashes[0],
      'a different key gives a different hash'
    );
  });

  await test('An EMPTY allowlist authorises nobody (fails closed)', async () => {
    /* The distinction between a locked door and an open one. An empty list must
     * never be read as "no restrictions" - getting this backwards is a classic
     * and catastrophic misconfiguration. */
    assertTrue(!cryptoModule.isAllowlisted(keys, ALLOWED, []), 'empty list allows nobody');
    assertTrue(!cryptoModule.isAllowlisted(keys, 'anyone@anywhere.com', []), 'still nobody');
  });

  /* =====================================================================
   * 4. Session tokens
   * ================================================================== */
  section('4. Session tokens');

  await test('A freshly signed session verifies and carries its claims', async () => {
    const token = cryptoModule.signSession(keys, { email: ALLOWED, purpose: 'admin-session' }, 3600, 1);
    const claims = cryptoModule.verifySession(keys, token, 1);
    assertTrue(Boolean(claims), 'it verifies');
    assertEqual(claims.email, ALLOWED, 'email claim');
    assertTrue(typeof claims.exp === 'number', 'it has an expiry');
    assertTrue(typeof claims.jti === 'string', 'it has a unique id');
  });

  await test('Two sessions issued in the same second still differ', async () => {
    const a = cryptoModule.signSession(keys, { email: ALLOWED }, 3600, 1);
    const b = cryptoModule.signSession(keys, { email: ALLOWED }, 3600, 1);
    assertTrue(a !== b, 'the random jti makes them distinct');
  });

  await test('A TAMPERED session is rejected', async () => {
    const token = cryptoModule.signSession(keys, { email: ALLOWED }, 3600, 1);
    const [body, mac] = token.split('.');

    // Swap the payload for one naming a different user, keeping the old MAC.
    const forged = Buffer.from(
      JSON.stringify({
        email: 'attacker@evil.com',
        purpose: 'admin-session',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        epoch: 1,
      })
    ).toString('base64url');

    assertEqual(cryptoModule.verifySession(keys, `${forged}.${mac}`, 1), null, 'forged payload');
    assertEqual(
      cryptoModule.verifySession(keys, `${body}.${'A'.repeat(mac.length)}`, 1),
      null,
      'forged signature'
    );
  });

  await test('An EXPIRED session is rejected', async () => {
    const token = cryptoModule.signSession(keys, { email: ALLOWED }, -10, 1);
    assertEqual(cryptoModule.verifySession(keys, token, 1), null, 'already expired');
  });

  await test('Bumping the EPOCH invalidates every existing session', async () => {
    /* The escape hatch for stateless tokens: you cannot revoke one, but you can
     * revoke all of them at once by changing a number in .env. */
    const token = cryptoModule.signSession(keys, { email: ALLOWED }, 3600, 1);
    assertTrue(Boolean(cryptoModule.verifySession(keys, token, 1)), 'valid at epoch 1');
    assertEqual(cryptoModule.verifySession(keys, token, 2), null, 'dead at epoch 2');
  });

  await test('A session signed with a DIFFERENT key is rejected', async () => {
    const otherKeys = cryptoModule.createKeyRing(
      cryptoModule.generateMasterKey().toString('hex')
    );
    const foreign = cryptoModule.signSession(otherKeys, { email: ALLOWED }, 3600, 1);
    assertEqual(cryptoModule.verifySession(keys, foreign, 1), null, 'foreign signature');
  });

  await test('Garbage session values are rejected without throwing', async () => {
    for (const bad of ['', '.', 'a.b.c', 'no-dot', 'x'.repeat(9000), null, undefined, 42, {}]) {
      assertEqual(cryptoModule.verifySession(keys, bad, 1), null, `garbage ${typeof bad}`);
    }
  });

  await test('The session sub-key is separate from the encryption key', async () => {
    assertTrue(
      !keys.session.equals(keys.encryption),
      'session signing must not reuse the data-encryption key'
    );
    assertTrue(!keys.session.equals(keys.mac), 'nor the row-integrity key');
    assertTrue(!keys.allowlist.equals(keys.blindIndex), 'allowlist and blind index differ too');
  });

  /* =====================================================================
   * 5. Cookies
   * ================================================================== */
  section('5. Cookie handling');

  await test('The session cookie is httpOnly and SameSite=Lax', async () => {
    const res = fakeRes();
    auth.setCookie(res, auth.SESSION_COOKIE, 'value123', 3600);
    const line = res.cookieLine(auth.SESSION_COOKIE);

    assertTrue(line.includes('HttpOnly'), 'HttpOnly - JavaScript cannot read it, so XSS cannot steal it');
    assertTrue(line.includes('SameSite=Lax'), 'SameSite=Lax - blocks cross-site fetch/POST, which is our CSRF defence');
    assertTrue(line.includes('Path=/'), 'Path=/');
    assertTrue(line.includes('Max-Age=3600'), 'Max-Age');
    // Secure is intentionally absent in development - the cookie would be
    // silently dropped over http://localhost.
    assertEqual(line.includes('Secure'), config.isProduction, 'Secure matches the environment');
  });

  await test('Two cookies on one response do not overwrite each other', async () => {
    /* res.setHeader replaces. Getting this wrong means the OAuth cookie silently
     * destroys the session cookie, or vice versa, and the symptom is an
     * intermittent failed login that is very hard to pin down. */
    const res = fakeRes();
    auth.setCookie(res, auth.OAUTH_COOKIE, 'pending', 120);
    auth.setCookie(res, auth.SESSION_COOKIE, 'session', 3600);
    assertEqual(res.cookieValue(auth.OAUTH_COOKIE), 'pending', 'first cookie survived');
    assertEqual(res.cookieValue(auth.SESSION_COOKIE), 'session', 'second cookie was added');
  });

  await test('Cookie parsing handles the awkward cases', async () => {
    const parsed = auth.parseCookies(
      fakeReq('a=1; b=hello%20world; c=; malformed; d=has=equals')
    );
    assertEqual(parsed.a, '1', 'simple value');
    assertEqual(parsed.b, 'hello world', 'percent-decoded');
    assertEqual(parsed.c, '', 'empty value');
    assertEqual(parsed.d, 'has=equals', 'value containing =');
    assertEqual(parsed.malformed, undefined, 'a piece with no = is ignored');
  });

  await test('A cookie named __proto__ cannot poison the object', async () => {
    /* parseCookies builds its jar with Object.create(null). Without that, a
     * cookie called __proto__ would write to the prototype chain - prototype
     * pollution, and a genuine remote code execution vector in some setups. */
    const parsed = auth.parseCookies(fakeReq('__proto__=polluted; x=1'));
    assertEqual(parsed.x, '1', 'normal cookie still parsed');
    assertEqual({}.polluted, undefined, 'Object.prototype was not touched');
  });

  await test('clearCookie produces an immediate expiry', async () => {
    const res = fakeRes();
    auth.clearCookie(res, auth.SESSION_COOKIE);
    const line = res.cookieLine(auth.SESSION_COOKIE);
    assertTrue(line.includes('Max-Age=0'), 'Max-Age=0');
    assertTrue(line.includes('Path=/'), 'Path must match, or the browser keeps the original');
  });

  /* =====================================================================
   * 6. getSession - the per-request gate
   * ================================================================== */
  section('6. Session validation on every request');

  await test('A valid session cookie is accepted', async () => {
    const token = cryptoModule.signSession(
      keys,
      { email: ALLOWED, name: 'Hamza Tahir', purpose: 'admin-session' },
      3600,
      config.session.epoch
    );
    const session = auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`));
    assertTrue(Boolean(session), 'accepted');
    assertEqual(session.email, ALLOWED, 'email');
  });

  await test('A session for a NON-allowlisted email is rejected on every request', async () => {
    /* The important one. The allowlist is re-checked per request, not just at
     * login - so removing someone from AUTHORIZED_USERS locks them out
     * immediately instead of leaving their session valid for hours.
     * Revocation you cannot rely on is not revocation. */
    const token = cryptoModule.signSession(
      keys,
      { email: 'attacker@evil.com', purpose: 'admin-session' },
      3600,
      config.session.epoch
    );
    assertEqual(
      auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`)),
      null,
      'a properly signed session for an unauthorised address is still refused'
    );
  });

  await test('A session with the wrong PURPOSE is rejected', async () => {
    // The short-lived OAuth cookie is signed with the same key. Without the
    // purpose check it could be presented as a login session.
    const token = cryptoModule.signSession(
      keys,
      { email: ALLOWED, purpose: 'oauth-pending' },
      3600,
      config.session.epoch
    );
    assertEqual(
      auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`)),
      null,
      'oauth-pending cannot be used as an admin session'
    );
  });

  await test('No cookie means no session', async () => {
    assertEqual(auth.getSession(fakeReq()), null, 'no header at all');
    assertEqual(auth.getSession(fakeReq('other=1')), null, 'unrelated cookies');
    assertEqual(auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=`)), null, 'empty value');
  });

  /* =====================================================================
   * 7. beginGoogleLogin
   * ================================================================== */
  section('7. Starting the OAuth flow');

  await test('The consent URL carries state, nonce and a PKCE S256 challenge', async () => {
    const res = fakeRes();
    const url = new URL(auth.beginGoogleLogin(res));

    assertEqual(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth', 'endpoint');
    assertEqual(url.searchParams.get('client_id'), TEST_CLIENT_ID, 'client_id');
    assertEqual(url.searchParams.get('response_type'), 'code', 'code flow, not implicit');
    assertEqual(url.searchParams.get('code_challenge_method'), 'S256', 'S256, never plain');
    assertEqual(url.searchParams.get('scope'), 'openid email profile', 'minimal scopes only');
    assertEqual(url.searchParams.get('prompt'), 'select_account', 'always show the chooser');
    assertTrue(url.searchParams.get('state').length >= 32, 'state is long enough to be unguessable');
    assertTrue(url.searchParams.get('nonce').length >= 32, 'nonce is long enough');
    assertTrue(Boolean(url.searchParams.get('code_challenge')), 'a PKCE challenge is present');
  });

  await test('The pending cookie is signed and holds the PKCE verifier', async () => {
    const res = fakeRes();
    const url = new URL(auth.beginGoogleLogin(res));
    const pendingToken = res.cookieValue(auth.OAUTH_COOKIE);
    assertTrue(Boolean(pendingToken), 'the cookie was set');

    const pending = cryptoModule.verifySession(keys, pendingToken, config.session.epoch);
    assertTrue(Boolean(pending), 'it is a valid signed token, so the browser cannot alter it');
    assertEqual(pending.purpose, 'oauth-pending', 'purpose');
    assertEqual(pending.state, url.searchParams.get('state'), 'state matches the URL');
    assertEqual(pending.nonce, url.searchParams.get('nonce'), 'nonce matches the URL');
    assertTrue(pending.codeVerifier.length >= 43, 'the PKCE verifier is stored');

    // The challenge must really be SHA-256 of the verifier, or PKCE proves nothing.
    const expectedChallenge = crypto
      .createHash('sha256')
      .update(pending.codeVerifier)
      .digest('base64url');
    assertEqual(
      url.searchParams.get('code_challenge'),
      expectedChallenge,
      'challenge = SHA-256(verifier)'
    );
  });

  await test('Every login attempt gets fresh state, nonce and verifier', async () => {
    const a = new URL(auth.beginGoogleLogin(fakeRes()));
    const b = new URL(auth.beginGoogleLogin(fakeRes()));
    assertTrue(a.searchParams.get('state') !== b.searchParams.get('state'), 'state differs');
    assertTrue(a.searchParams.get('nonce') !== b.searchParams.get('nonce'), 'nonce differs');
    assertTrue(
      a.searchParams.get('code_challenge') !== b.searchParams.get('code_challenge'),
      'PKCE challenge differs'
    );
  });

  await test('The pending cookie is short-lived', async () => {
    const res = fakeRes();
    auth.beginGoogleLogin(res);
    const line = res.cookieLine(auth.OAUTH_COOKIE);
    const maxAge = Number(/Max-Age=(\d+)/.exec(line)[1]);
    assertTrue(maxAge <= 300, `pending cookie lives ${maxAge}s - should be minutes, not hours`);
  });

  /* =====================================================================
   * 8. completeGoogleLogin - state validation
   * ================================================================== */
  section('8. Completing the flow: state validation');

  await test('A callback with NO pending cookie is refused', async () => {
    await assertRejects(
      auth.completeGoogleLogin(fakeReq(), fakeRes(), { code: 'x', state: 'y' }),
      'no pending login',
      'missing pending cookie'
    );
  });

  await test('A MISMATCHED state is refused (CSRF on the login flow)', async () => {
    /* Without the state check, an attacker can send you a crafted callback URL
     * containing THEIR authorization code, and you end up silently logged in as
     * them - then any CV you download goes to their account's view. */
    const res = fakeRes();
    auth.beginGoogleLogin(res);
    const pendingCookie = res.cookieValue(auth.OAUTH_COOKIE);

    await assertRejects(
      auth.completeGoogleLogin(
        fakeReq(`${auth.OAUTH_COOKIE}=${pendingCookie}`),
        fakeRes(),
        { code: 'some-code', state: 'a-state-we-never-issued' }
      ),
      'state mismatch',
      'wrong state'
    );
  });

  await test('A MISSING state is refused', async () => {
    const res = fakeRes();
    auth.beginGoogleLogin(res);
    const pendingCookie = res.cookieValue(auth.OAUTH_COOKIE);

    await assertRejects(
      auth.completeGoogleLogin(fakeReq(`${auth.OAUTH_COOKIE}=${pendingCookie}`), fakeRes(), {
        code: 'some-code',
        state: undefined,
      }),
      'did not return a state',
      'no state'
    );
  });

  await test('A TAMPERED pending cookie is refused', async () => {
    const res = fakeRes();
    auth.beginGoogleLogin(res);
    const original = res.cookieValue(auth.OAUTH_COOKIE);
    // Change one character of the signature.
    const broken = original.slice(0, -1) + (original.at(-1) === 'A' ? 'B' : 'A');

    await assertRejects(
      auth.completeGoogleLogin(fakeReq(`${auth.OAUTH_COOKIE}=${broken}`), fakeRes(), {
        code: 'x',
        state: 'y',
      }),
      'invalid or has expired',
      'tampered pending cookie'
    );
  });

  await test('The pending cookie is cleared even when the callback fails', async () => {
    /* One-shot. Leaving it in place would let the same authorization code be
     * replayed against the same pending state. */
    const beginRes = fakeRes();
    auth.beginGoogleLogin(beginRes);
    const pendingCookie = beginRes.cookieValue(auth.OAUTH_COOKIE);

    const callbackRes = fakeRes();
    try {
      await auth.completeGoogleLogin(
        fakeReq(`${auth.OAUTH_COOKIE}=${pendingCookie}`),
        callbackRes,
        { code: 'x', state: 'wrong' }
      );
    } catch {
      /* expected */
    }
    const line = callbackRes.cookieLine(auth.OAUTH_COOKIE);
    assertTrue(Boolean(line), 'a Set-Cookie for the pending cookie was issued');
    assertTrue(line.includes('Max-Age=0'), 'and it expires it immediately');
  });

  /* =====================================================================
   * Wrap up
   * ================================================================== */
  jwksServer.close();

  const total = results.passed + results.failed;
  console.log(`\n${BOLD}=============================================${RESET}`);
  console.log(
    `${BOLD}RESULT: ${results.passed}/${total} passed${RESET}` +
      (results.failed > 0
        ? `  ${RED}(${results.failed} failed)${RESET}`
        : `  ${GREEN}- all green${RESET}`)
  );
  console.log(`${BOLD}=============================================${RESET}`);

  if (results.failed > 0) {
    console.log(`\n${RED}Failures:${RESET}`);
    results.failures.forEach((f, i) => {
      console.log(`  ${i + 1}. ${f.description}`);
      console.log(`     ${DIM}${f.message}${RESET}`);
    });
    console.log('');
    process.exitCode = 1;
  } else {
    console.log('');
  }
}

run().catch((err) => {
  console.error('\nThe auth test runner crashed:', err);
  if (jwksServer) jwksServer.close();
  process.exit(1);
});
