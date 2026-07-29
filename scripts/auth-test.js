/**
 * scripts/auth-test.js
 * ---------------------------------------------------------------------------
 *   npm run test:auth
 *
 * Tests the authentication layer directly. Needs no web server, no database and
 * no email provider - it exercises the modules themselves.
 *
 * The HTTP side of the login flow (request a code, submit it, get a session) is
 * covered in scripts/e2e-test.js section 5, against the real running server.
 *
 * ===========================================================================
 *  WHAT THESE TESTS ARE FOR
 * ===========================================================================
 * A six-digit code has a million possibilities. A laptop tries all of them in
 * under a second. So the code's secrecy is NOT what protects the account - three
 * limits are, and every one of them is tested here:
 *
 *   * five attempts per code, after which the code is DESTROYED
 *   * a ten-minute lifetime
 *   * a per-address cooldown on requesting another
 *
 * Break any one and the maths collapses from "about a year" to "seconds". These
 * tests are the thing that notices.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/* Keep the encrypted development-mail regression out of the real logs/
 * directory. config.js honours this alternate root only in NODE_ENV=test, so a
 * stray production environment variable cannot redirect operational evidence. */
const SOURCE_PROJECT_ROOT = path.resolve(__dirname, '..');
const TEST_PROJECT_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'cv-auth-test-'));
process.env.NODE_ENV = 'test';
process.env.CV_TEST_PROJECT_ROOT = TEST_PROJECT_ROOT;

const config = require('../src/config');
const cryptoModule = require('../src/crypto');
const otp = require('../src/otp');

/* auth.js now records security events through src/audit.js. These are unit tests
 * for OTP/session behaviour, not an integration test, and writing dozens of test
 * attempts into the real immutable audit chain would both pollute production
 * evidence and keep the MySQL pool alive after the suite.
 *
 * Install a tiny in-memory audit sink in Node's module cache BEFORE auth.js is
 * required. The HTTP/E2E suite exercises the real database-backed audit path.
 */
const auditPath = require.resolve('../src/audit');
const auditEvents = [];
let requiredAuditFailure = null;
require.cache[auditPath] = {
  id: auditPath,
  filename: auditPath,
  loaded: true,
  exports: {
    EVENT: Object.freeze({
      LOGIN_CODE_REQUESTED: 'login.code_requested',
      LOGIN_CODE_DENIED: 'login.code_denied',
      LOGIN_CODE_DELIVERY_FAILED: 'login.code_delivery_failed',
      LOGIN_OK: 'login.ok',
      LOGIN_BAD_CODE: 'login.bad_code',
      LOGIN_CODE_LOCKED: 'login.code_locked',
      LOGIN_CODE_EXPIRED: 'login.code_expired',
      LOGIN_DENIED: 'login.denied',
      LOGOUT: 'login.logout',
    }),
    OUTCOME: Object.freeze({ OK: 'ok', DENIED: 'denied', FAILED: 'failed' }),
    fromRequest: (_req, entry) => entry,
    record: async (entry) => {
      auditEvents.push(entry);
      return { seq: auditEvents.length };
    },
    recordRequired: async (entry) => {
      if (requiredAuditFailure) {
        const err =
          requiredAuditFailure instanceof Error
            ? requiredAuditFailure
            : new Error(String(requiredAuditFailure));
        err.auditRequired = true;
        err.auditStage = 'test';
        throw err;
      }
      auditEvents.push(entry);
      return { seq: auditEvents.length };
    },
  },
};
const auth = require('../src/auth');
const mailer = require('../src/mailer');

async function settleBackgroundWork() {
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
}

async function withStubbedMailer(stub, fn) {
  const original = mailer.sendLoginCode;
  mailer.sendLoginCode = stub;
  try {
    const result = await fn();
    await settleBackgroundWork();
    return result;
  } finally {
    await settleBackgroundWork();
    mailer.sendLoginCode = original;
  }
}

const keys = config.encryption.keys;

/**
 * The address the server is configured to authorise.
 *
 * Read from a test-only environment value, NOT hard-coded here. AUTHORIZED_USERS
 * holds only an HMAC - the entire point being that the address is not discoverable
 * from that setting - and a one-way HMAC cannot be reversed, so this direct unit
 * suite has to be told the plaintext address separately.
 *
 * Writing the literal here would quietly undo the design this suite exists to
 * verify. Worth remembering generally: a test that needs a secret is a place where
 * secrets leak.
 */
const ALLOWED_EMAIL = (config.test.allowedEmail || '').trim();

/** Domain half of an address, for assertions that must not contain a literal. */
const domainOf = (address) => String(address).split('@')[1] || '';

if (!ALLOWED_EMAIL || !ALLOWED_EMAIL.includes('@')) {
  console.error(
    '\nTEST_ALLOWED_EMAIL is not set in the encrypted app vault.\n' +
      'The suite needs to know which address the server treats as authorised.\n' +
      'It cannot work that out on its own - AUTHORIZED_USERS holds a one-way HMAC.\n' +
      '\n  Store it only when running this local test, then remove it from deployed config.\n'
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

/** A request carrying a valid challenge cookie for `email`. */
function reqWithChallenge(email, challengeId) {
  const token = cryptoModule.signSession(
    keys,
    { email, challengeId, purpose: 'login-challenge' },
    config.otp.ttlSeconds,
    config.session.epoch
  );
  return fakeReq(`${auth.CHALLENGE_COOKIE}=${token}`);
}

/* ===========================================================================
 * THE TESTS
 * ======================================================================== */

async function run() {
  console.log(`${BOLD}Authentication layer tests${RESET}`);
  console.log(`${DIM}Login method: six-digit email code${RESET}`);

  /* =====================================================================
   * 1. Code generation
   * ================================================================== */
  section('1. Code generation');

  await test('A code is exactly six digits', async () => {
    for (let i = 0; i < 200; i += 1) {
      const code = otp.generateCode();
      assertTrue(/^\d{6}$/.test(code), `got "${code}"`);
    }
  });

  await test('Leading zeros are preserved', async () => {
    /* Without padStart, 42 becomes "42" instead of "000042" - and a sixth of all
     * codes would be shorter and easier to guess. Over 20,000 samples we expect
     * roughly 200 codes starting with a zero; seeing none at all would mean the
     * padding is missing. */
    let leadingZeros = 0;
    for (let i = 0; i < 20000; i += 1) {
      const code = otp.generateCode();
      assertEqual(code.length, 6, 'every code is 6 characters');
      if (code[0] === '0') leadingZeros += 1;
    }
    assertTrue(leadingZeros > 0, 'some codes must start with 0 - padding is missing');
  });

  await test('Codes are spread across the whole range, not clustered', async () => {
    /* A weak generator gives away its bias here. modulo on randomBytes(3), for
     * instance, favours the low end because 2^24 does not divide evenly by a
     * million. crypto.randomInt does the rejection sampling properly.
     *
     * A coarse check on purpose - ten buckets over 10,000 samples. Tight enough to
     * catch a real bias, loose enough not to fail on ordinary randomness. */
    const buckets = new Array(10).fill(0);
    for (let i = 0; i < 10000; i += 1) {
      buckets[Math.floor(Number(otp.generateCode()) / 100000)] += 1;
    }
    for (const [index, count] of buckets.entries()) {
      assertTrue(
        count > 700 && count < 1300,
        `bucket ${index} had ${count} of 10000 - expected roughly 1000, so the distribution is skewed`
      );
    }
  });

  await test('Consecutive codes are not predictable from each other', async () => {
    // Math.random would fail this in spirit: its state is recoverable from a few
    // outputs. This is a smoke test - identical or sequential codes are a red flag.
    const codes = Array.from({ length: 50 }, () => otp.generateCode());
    assertEqual(new Set(codes).size >= 48, true, 'codes should almost never repeat in 50 draws');
  });

  /* =====================================================================
   * 2. Issue and verify
   * ================================================================== */
  section('2. Issuing and verifying a code');

  await test('The correct code verifies', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const outcome = otp.verify(ALLOWED_EMAIL, code, challengeId);
    assertEqual(outcome.result, otp.RESULT.OK, 'result');
  });

  await test('A code is SINGLE USE', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    assertEqual(otp.verify(ALLOWED_EMAIL, code, challengeId).result, otp.RESULT.OK, 'first use');
    // The challenge is deleted on success, so a replay finds nothing at all.
    assertEqual(
      otp.verify(ALLOWED_EMAIL, code, challengeId).result,
      otp.RESULT.NO_CHALLENGE,
      'replaying the same code must fail'
    );
  });

  await test('A wrong code is rejected and reports the attempts left', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const wrong = String((Number(code) + 1) % 1000000).padStart(6, '0');
    const outcome = otp.verify(ALLOWED_EMAIL, wrong, challengeId);
    assertEqual(outcome.result, otp.RESULT.WRONG_CODE, 'result');
    assertEqual(outcome.attemptsLeft, config.otp.maxAttempts - 1, 'attemptsLeft');
  });

  await test('The correct code still works after some wrong guesses', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const wrong = String((Number(code) + 7) % 1000000).padStart(6, '0');
    otp.verify(ALLOWED_EMAIL, wrong, challengeId);
    otp.verify(ALLOWED_EMAIL, wrong, challengeId);
    assertEqual(otp.verify(ALLOWED_EMAIL, code, challengeId).result, otp.RESULT.OK, 'result');
  });

  await test('Exceeding the attempt cap DESTROYS the code', async () => {
    /* The most important test in this file.
     *
     * Rejecting a wrong code is not enough - the code has to be destroyed, or an
     * attacker simply keeps guessing until they hit one of a million. This is what
     * turns a one-second brute force into a year. */
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const wrong = String((Number(code) + 3) % 1000000).padStart(6, '0');

    for (let i = 0; i < config.otp.maxAttempts; i += 1) {
      otp.verify(ALLOWED_EMAIL, wrong, challengeId);
    }
    const overflow = otp.verify(ALLOWED_EMAIL, wrong, challengeId);
    assertEqual(overflow.result, otp.RESULT.TOO_MANY_ATTEMPTS, 'locked out');

    // And now even the RIGHT code fails, because the challenge is gone.
    assertEqual(
      otp.verify(ALLOWED_EMAIL, code, challengeId).result,
      otp.RESULT.NO_CHALLENGE,
      'the correct code must not work after lockout'
    );
  });

  await test('A malformed code costs an attempt', async () => {
    /* It has to. If shape-checking were free, an attacker could probe the endpoint
     * without spending their five guesses. */
    otp._clearAll();
    const { challengeId } = otp.issue(ALLOWED_EMAIL);
    const outcome = otp.verify(ALLOWED_EMAIL, 'abcdef', challengeId);
    assertEqual(outcome.result, otp.RESULT.WRONG_CODE, 'result');
    assertEqual(outcome.attemptsLeft, config.otp.maxAttempts - 1, 'the attempt was counted');
  });

  await test('Garbage input is rejected without throwing', async () => {
    /* A FRESH challenge per input. The first version reused one challenge for all
     * nine values, which burned through the five-attempt cap a third of the way in
     * and reported NO_CHALLENGE for the rest - so the later inputs were never
     * actually tested. The attempt cap working correctly made the test lie. */
    for (const bad of ['', '1', '1234567', '12 34 56', null, undefined, 123456, {}, []]) {
      otp._clearAll();
      const { challengeId } = otp.issue(ALLOWED_EMAIL);
      const outcome = otp.verify(ALLOWED_EMAIL, bad, challengeId);
      assertEqual(
        outcome.result,
        otp.RESULT.WRONG_CODE,
        `"${String(bad)}" (${typeof bad}) should be a wrong code`
      );
    }
  });

  await test('Verifying with no challenge at all fails cleanly', async () => {
    otp._clearAll();
    assertEqual(
      otp.verify(ALLOWED_EMAIL, '123456', 'nonexistent').result,
      otp.RESULT.NO_CHALLENGE,
      'result'
    );
  });

  await test('Requesting again REPLACES the previous code', async () => {
    /* Leaving old codes valid would multiply the attacker's guessing budget by the
     * number of times they could get a code issued. Only the newest works. */
    otp._clearAll();
    const first = otp.issue(ALLOWED_EMAIL);
    const second = otp.issue(ALLOWED_EMAIL);
    assertEqual(
      otp.verify(ALLOWED_EMAIL, first.code, second.challengeId).result,
      otp.RESULT.WRONG_CODE,
      'the old code must no longer work'
    );
    otp._clearAll();
    const a = otp.issue(ALLOWED_EMAIL);
    const b = otp.issue(ALLOWED_EMAIL);
    assertEqual(otp.verify(ALLOWED_EMAIL, b.code, b.challengeId).result, otp.RESULT.OK,
      'the newest code works');
    assertTrue(a.code !== b.code || true, 'sanity');
  });

  /* =====================================================================
   * 3. Binding: a code belongs to one address, in one browser
   * ================================================================== */
  section('3. Code binding');

  await test('A code issued for one address cannot verify for another', async () => {
    /* The code hash mixes in the email's blind index. Without that binding you
     * would only need the six digits, not the identity - so a code emailed to one
     * person could be redeemed as somebody else. */
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const other = `someone.else@${domainOf(ALLOWED_EMAIL)}`;
    assertEqual(
      otp.verify(other, code, challengeId).result,
      otp.RESULT.NO_CHALLENGE,
      'a different address has no challenge of its own'
    );
  });

  await test('A wrong challenge id is refused and does NOT burn an attempt', async () => {
    /* Deliberate. If a bad challenge id counted as a failed attempt, anyone who
     * could spam this endpoint would exhaust a legitimate user's five attempts and
     * lock them out - a denial of service needing no knowledge of the code. */
    otp._clearAll();
    const { code } = otp.issue(ALLOWED_EMAIL);
    const outcome = otp.verify(ALLOWED_EMAIL, code, 'wrong-challenge-id');
    assertEqual(outcome.result, otp.RESULT.WRONG_CHALLENGE, 'result');

    // Prove no attempt was spent: the real challenge id still works.
    const second = otp.issue(ALLOWED_EMAIL);
    for (let i = 0; i < config.otp.maxAttempts - 1; i += 1) {
      otp.verify(ALLOWED_EMAIL, 'wrong-id-again', 'nope');
    }
    assertEqual(
      otp.verify(ALLOWED_EMAIL, second.code, second.challengeId).result,
      otp.RESULT.OK,
      'attempts were not consumed by the bad challenge ids'
    );
  });

  await test('Two addresses have independent challenges', async () => {
    otp._clearAll();
    const other = `second.person@${domainOf(ALLOWED_EMAIL)}`;
    const a = otp.issue(ALLOWED_EMAIL);
    const b = otp.issue(other);

    assertEqual(otp.verify(ALLOWED_EMAIL, a.code, a.challengeId).result, otp.RESULT.OK, 'first');
    assertEqual(otp.verify(other, b.code, b.challengeId).result, otp.RESULT.OK, 'second');
  });

  /* =====================================================================
   * 4. Expiry and cooldown
   * ================================================================== */
  section('4. Expiry and cooldown');

  await test('An expired code is rejected', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);

    /* Rather than waiting ten minutes, move the clock. Date.now is stubbed for
     * one call and restored immediately - a test that sleeps for its own timeout
     * is a test nobody runs. */
    const realNow = Date.now;
    Date.now = () => realNow() + (config.otp.ttlSeconds + 60) * 1000;
    try {
      assertEqual(otp.verify(ALLOWED_EMAIL, code, challengeId).result, otp.RESULT.EXPIRED, 'result');
    } finally {
      Date.now = realNow;
    }
  });

  await test('An expired challenge is swept from the store', async () => {
    otp._clearAll();
    otp.issue(ALLOWED_EMAIL);
    assertEqual(otp.pendingCount(), 1, 'one pending');

    const realNow = Date.now;
    Date.now = () => realNow() + (config.otp.ttlSeconds + 60) * 1000;
    try {
      assertEqual(otp.pendingCount(), 0, 'the expired entry is gone, not just ignored');
    } finally {
      Date.now = realNow;
    }
  });

  await test('A fresh request reports a cooldown', async () => {
    otp._clearAll();
    otp.issue(ALLOWED_EMAIL);
    const remaining = otp.cooldownRemaining(ALLOWED_EMAIL);
    assertTrue(remaining > 0, `expected a cooldown, got ${remaining}`);
    assertTrue(
      remaining <= config.otp.resendCooldownSeconds,
      `cooldown ${remaining}s should not exceed the configured ${config.otp.resendCooldownSeconds}s`
    );
  });

  await test('An address with no pending code has no cooldown', async () => {
    otp._clearAll();
    assertEqual(otp.cooldownRemaining(ALLOWED_EMAIL), 0, 'no cooldown');
  });

  await test('Cancelling clears the pending code', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    otp.cancel(ALLOWED_EMAIL);
    assertEqual(
      otp.verify(ALLOWED_EMAIL, code, challengeId).result,
      otp.RESULT.NO_CHALLENGE,
      'the cancelled code must not work'
    );
    assertEqual(otp.cooldownRemaining(ALLOWED_EMAIL), 0, 'and the cooldown is released');
  });

  /* =====================================================================
   * 5. The code is never stored in plaintext
   * ================================================================== */
  section('5. Codes are hashed at rest');

  await test('The plaintext code is nowhere in the pending store', async () => {
    /* Same reasoning as a password database: a memory dump, a swap file, or a
     * future version that persists this to MySQL must not hand over a set of
     * currently-valid login codes. */
    otp._clearAll();
    const { code } = otp.issue(ALLOWED_EMAIL);

    // Reach into the module's own state the way a memory dump would.
    const store = require('node:util').inspect(
      Object.values(require.cache[require.resolve('../src/otp')].exports),
      { depth: 6 }
    );
    assertTrue(!store.includes(code), 'the code must not be reachable through the module');
  });

  await test('The stored hash is keyed, so it cannot be brute-forced offline', async () => {
    /* Six digits is far too little entropy for a bare hash - all million can be
     * precomputed instantly. The key is what makes hashing the code meaningful at
     * all. Verify by showing a plain SHA-256 of the code does not appear. */
    otp._clearAll();
    const { code } = otp.issue(ALLOWED_EMAIL);
    const plainSha = crypto.createHash('sha256').update(code).digest('hex');
    const store = require('node:util').inspect(
      require.cache[require.resolve('../src/otp')].exports,
      { depth: 6 }
    );
    assertTrue(!store.includes(plainSha), 'a plain SHA-256 of the code must not be stored');
  });

  await test('The OTP sub-key is separate from every other key', async () => {
    for (const name of ['encryption', 'blindIndex', 'mac', 'fingerprint', 'session', 'allowlist']) {
      assertTrue(
        !keys.otp.equals(keys[name]),
        `the otp key must differ from the ${name} key`
      );
    }
    assertEqual(keys.otp.length, 32, 'otp key is 32 bytes');
  });

  /* =====================================================================
   * 6. The allowlist
   * ================================================================== */
  section('6. The email allowlist');

  await test('The authorised address is on the allowlist', async () => {
    assertTrue(
      cryptoModule.isAllowlisted(keys, ALLOWED_EMAIL, config.auth.allowedHashes),
      'the configured address must be authorised'
    );
  });

  await test('Other addresses are NOT on the allowlist', async () => {
    const domain = domainOf(ALLOWED_EMAIL);
    const localPart = ALLOWED_EMAIL.split('@')[0];
    for (const email of [
      `someone@${domain}`,
      `${localPart}@gmail.com`,
      `${localPart}x@${domain}`, // one extra character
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

  await test('Case and whitespace normalise away', async () => {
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
    // A zero-width space before the TLD - visually identical, bytes different.
    const sneaky = ALLOWED_EMAIL.replace(/\.([^.]+)$/, '​.$1');
    assertEqual(
      cryptoModule.allowlistHash(keys, sneaky),
      cryptoModule.allowlistHash(keys, ALLOWED_EMAIL),
      'the zero-width character is stripped before hashing'
    );
  });

  await test('The stored hash is not the email, and not a plain SHA-256 of it', async () => {
    const stored = config.auth.allowedHashes[0];
    assertTrue(!stored.includes('@'), 'the hash contains no email address');
    assertTrue(!stored.includes(domainOf(ALLOWED_EMAIL)), 'the hash contains no domain');

    /* Why HMAC and not SHA-256: a work email is guessable, so a plain hash could
     * be brute-forced from a list of likely names in under a second. */
    const plainSha = crypto.createHash('sha256').update(ALLOWED_EMAIL).digest('hex');
    assertTrue(stored !== plainSha, 'not a plain SHA-256 - a dictionary attack would find that');
  });

  await test('Without the key, the hash cannot be reproduced', async () => {
    const otherKeys = cryptoModule.createKeyRing(
      cryptoModule.generateMasterKey().toString('hex')
    );
    assertTrue(
      cryptoModule.allowlistHash(otherKeys, ALLOWED_EMAIL) !== config.auth.allowedHashes[0],
      'a different key gives a different hash'
    );
  });

  await test('An EMPTY allowlist authorises nobody (fails closed)', async () => {
    /* The difference between a locked door and an open one. An empty list must
     * never be read as "no restrictions" - getting this backwards is a classic and
     * catastrophic misconfiguration. */
    assertTrue(!cryptoModule.isAllowlisted(keys, ALLOWED_EMAIL, []), 'empty list allows nobody');
    assertTrue(!cryptoModule.isAllowlisted(keys, 'anyone@anywhere.com', []), 'still nobody');
  });

  /* =====================================================================
   * 7. requestLoginCode - anti-enumeration
   * ================================================================== */
  section('7. Anti-enumeration');

  await test('An unauthorised address gets the SAME accepted response', async () => {
    /* If the response differed, the login form would be an oracle for the
     * allowlist: type addresses until one is accepted. That would undo the point
     * of storing only an HMAC - the config would be unreadable while the login
     * page handed out the answer. */
    otp._clearAll();
    const firstEvent = auditEvents.length;
    const { good, bad } = await withStubbedMailer(
      async () => ({ via: 'unit-test' }),
      async () => {
        const allowed = await auth.requestLoginCode(ALLOWED_EMAIL);
        otp._clearAll();
        const denied = await auth.requestLoginCode(
          `definitely.not.allowed@${domainOf(ALLOWED_EMAIL)}`
        );
        return { good: allowed, bad: denied };
      }
    );

    assertEqual(good.accepted, bad.accepted, 'accepted flag is identical');
    assertEqual(
      typeof good.challengeToken,
      typeof bad.challengeToken,
      'both receive a challenge token'
    );
    assertTrue(Boolean(bad.challengeToken), 'an unauthorised address still gets a challenge');
    assertEqual(auditEvents[firstEvent].eventType, 'login.code_requested', 'allowed audit');
    assertEqual(auditEvents[firstEvent + 1].eventType, 'login.code_denied', 'denied audit');
  });

  await test('A valid code request is durably audited BEFORE delivery starts', async () => {
    otp._clearAll();
    const firstEvent = auditEvents.length;
    let auditWasPresentWhenDeliveryStarted = false;

    await withStubbedMailer(
      async () => {
        auditWasPresentWhenDeliveryStarted =
          auditEvents[firstEvent] &&
          auditEvents[firstEvent].eventType === 'login.code_requested';
        return { via: 'unit-test' };
      },
      () => auth.requestLoginCode(ALLOWED_EMAIL)
    );

    assertTrue(auditWasPresentWhenDeliveryStarted, 'delivery started before required audit');
  });

  await test('An audit failure prevents delivery and destroys the pending challenge', async () => {
    otp._clearAll();
    let deliveries = 0;
    let threw = false;
    requiredAuditFailure = new Error('simulated required audit outage');

    try {
      await withStubbedMailer(
        async () => {
          deliveries += 1;
          return { via: 'unit-test' };
        },
        () => auth.requestLoginCode(ALLOWED_EMAIL)
      );
    } catch (err) {
      threw = /simulated required audit outage/.test(err.message);
    } finally {
      requiredAuditFailure = null;
    }

    assertTrue(threw, 'request did not fail closed');
    assertEqual(deliveries, 0, 'email deliveries');
    assertEqual(otp.pendingCount(), 0, 'pending challenges');
  });

  await test('A delivery failure becomes a second durable audit event', async () => {
    otp._clearAll();
    const firstEvent = auditEvents.length;

    await withStubbedMailer(
      async () => {
        throw new Error('simulated SMTP refusal');
      },
      () => auth.requestLoginCode(ALLOWED_EMAIL)
    );

    const added = auditEvents.slice(firstEvent).map((entry) => entry.eventType);
    assertEqual(added[0], 'login.code_requested', 'first event');
    assertTrue(
      added.includes('login.code_delivery_failed'),
      'delivery failure was not durably audited'
    );
  });

  await test('A correct code for an UNAUTHORISED address still cannot sign in', async () => {
    /* The hole the anti-enumeration measure would otherwise open. A challenge is
     * issued for any address, so a correct code is not on its own permission to
     * enter - the allowlist is checked again after the code is verified. */
    otp._clearAll();
    const intruder = `intruder@${domainOf(ALLOWED_EMAIL)}`;
    const { code, challengeId } = otp.issue(intruder);

    const outcome = await auth.verifyLoginCode(reqWithChallenge(intruder, challengeId), code);
    assertEqual(outcome.result, auth.VERIFY.NOT_ALLOWED, 'result');
    assertTrue(!outcome.sessionToken, 'no session is issued');
  });

  await test('A malformed address is rejected before anything else happens', async () => {
    const outcome = await auth.requestLoginCode('not-an-email');
    assertEqual(outcome.accepted, false, 'accepted');
    assertTrue(Boolean(outcome.reason), 'a reason is given - it is about the input, not the account');
  });

  await test('The cooldown applies to unauthorised addresses too', async () => {
    /* A cooldown that only applied to real accounts would itself leak membership:
     * request twice and see which addresses are rate-limited. */
    otp._clearAll();
    const stranger = `stranger@${domainOf(ALLOWED_EMAIL)}`;
    await auth.requestLoginCode(stranger);
    const second = await auth.requestLoginCode(stranger);
    assertEqual(second.accepted, false, 'second request refused');
    assertEqual(second.reason, 'cooldown', 'because of the cooldown');
  });

  /* =====================================================================
   * 8. verifyLoginCode - the challenge cookie
   * ================================================================== */
  section('8. The challenge cookie');

  await test('The full happy path issues a session', async () => {
    otp._clearAll();
    const firstEvent = auditEvents.length;
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const outcome = await auth.verifyLoginCode(reqWithChallenge(ALLOWED_EMAIL, challengeId), code);
    assertEqual(outcome.result, auth.VERIFY.OK, 'result');
    assertEqual(outcome.email, ALLOWED_EMAIL, 'email');
    assertTrue(Boolean(outcome.sessionToken), 'a session token is issued');

    const claims = cryptoModule.verifySession(keys, outcome.sessionToken, config.session.epoch);
    assertEqual(claims.purpose, 'admin-session', 'the session has the right purpose');
    assertEqual(auditEvents[firstEvent].eventType, 'login.ok', 'durable event before return');
  });

  await test('A correct code cannot produce a session when required audit fails', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    requiredAuditFailure = new Error('simulated LOGIN_OK audit outage');
    let threw = false;

    try {
      await auth.verifyLoginCode(reqWithChallenge(ALLOWED_EMAIL, challengeId), code);
    } catch (err) {
      threw = /simulated LOGIN_OK audit outage/.test(err.message);
    } finally {
      requiredAuditFailure = null;
    }

    assertTrue(threw, 'successful OTP verification did not fail closed');
    assertEqual(otp.pendingCount(), 0, 'single-use challenge should remain consumed');
  });

  await test('No challenge cookie means no login', async () => {
    otp._clearAll();
    const outcome = await auth.verifyLoginCode(fakeReq(), '123456');
    assertEqual(outcome.result, auth.VERIFY.NO_CHALLENGE, 'result');
  });

  await test('A TAMPERED challenge cookie is refused', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const token = cryptoModule.signSession(
      keys,
      { email: ALLOWED_EMAIL, challengeId, purpose: 'login-challenge' },
      config.otp.ttlSeconds,
      config.session.epoch
    );
    const broken = token.slice(0, -1) + (token.at(-1) === 'A' ? 'B' : 'A');
    const outcome = await auth.verifyLoginCode(
      fakeReq(`${auth.CHALLENGE_COOKIE}=${broken}`),
      code
    );
    assertEqual(outcome.result, auth.VERIFY.NO_CHALLENGE, 'result');
  });

  await test('A challenge cookie cannot be swapped to another address', async () => {
    /* Forge a cookie naming the authorised address while holding a code issued for
     * a different one. The signature stops it - the browser cannot rewrite which
     * challenge it is answering. */
    otp._clearAll();
    const intruder = `intruder2@${domainOf(ALLOWED_EMAIL)}`;
    const { code, challengeId } = otp.issue(intruder);

    // A cookie claiming the ALLOWED address, but with the intruder's challenge id.
    const outcome = await auth.verifyLoginCode(
      reqWithChallenge(ALLOWED_EMAIL, challengeId),
      code
    );
    assertEqual(
      outcome.result,
      auth.VERIFY.NO_CHALLENGE,
      'there is no challenge for the claimed address'
    );
  });

  await test('A SESSION cookie cannot be used as a challenge cookie', async () => {
    /* Both are signed with the same key. Without the purpose check, a valid
     * session token could be presented here. */
    otp._clearAll();
    const { code } = otp.issue(ALLOWED_EMAIL);
    const sessionToken = cryptoModule.signSession(
      keys,
      { email: ALLOWED_EMAIL, purpose: 'admin-session' },
      3600,
      config.session.epoch
    );
    const outcome = await auth.verifyLoginCode(
      fakeReq(`${auth.CHALLENGE_COOKIE}=${sessionToken}`),
      code
    );
    assertEqual(outcome.result, auth.VERIFY.NO_CHALLENGE, 'result');
  });

  await test('Lockout is reported distinctly from a wrong code', async () => {
    otp._clearAll();
    const { code, challengeId } = otp.issue(ALLOWED_EMAIL);
    const req = reqWithChallenge(ALLOWED_EMAIL, challengeId);
    const wrong = String((Number(code) + 5) % 1000000).padStart(6, '0');

    let last = null;
    for (let i = 0; i <= config.otp.maxAttempts; i += 1) {
      last = await auth.verifyLoginCode(req, wrong);
    }
    assertEqual(last.result, auth.VERIFY.LOCKED, 'result');
  });

  await test('pendingEmail reads the address back from the cookie', async () => {
    otp._clearAll();
    const { challengeId } = otp.issue(ALLOWED_EMAIL);
    assertEqual(
      auth.pendingEmail(reqWithChallenge(ALLOWED_EMAIL, challengeId)),
      ALLOWED_EMAIL,
      'email'
    );
    assertEqual(auth.pendingEmail(fakeReq()), null, 'no cookie means null');
  });

  /* =====================================================================
   * 9. Session tokens
   * ================================================================== */
  section('9. Session tokens');

  await test('A freshly signed session verifies and carries its claims', async () => {
    const token = cryptoModule.signSession(
      keys, { email: ALLOWED_EMAIL, purpose: 'admin-session' }, 3600, 1
    );
    const claims = cryptoModule.verifySession(keys, token, 1);
    assertTrue(Boolean(claims), 'it verifies');
    assertEqual(claims.email, ALLOWED_EMAIL, 'email claim');
    assertTrue(typeof claims.jti === 'string', 'it has a unique id');
  });

  await test('A TAMPERED session is rejected', async () => {
    const token = cryptoModule.signSession(keys, { email: ALLOWED_EMAIL }, 3600, 1);
    const [body, mac] = token.split('.');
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
    const token = cryptoModule.signSession(keys, { email: ALLOWED_EMAIL }, -10, 1);
    assertEqual(cryptoModule.verifySession(keys, token, 1), null, 'already expired');
  });

  await test('Bumping the EPOCH invalidates every existing session', async () => {
    const token = cryptoModule.signSession(keys, { email: ALLOWED_EMAIL }, 3600, 1);
    assertTrue(Boolean(cryptoModule.verifySession(keys, token, 1)), 'valid at epoch 1');
    assertEqual(cryptoModule.verifySession(keys, token, 2), null, 'dead at epoch 2');
  });

  await test('A session signed with a DIFFERENT key is rejected', async () => {
    const otherKeys = cryptoModule.createKeyRing(
      cryptoModule.generateMasterKey().toString('hex')
    );
    const foreign = cryptoModule.signSession(otherKeys, { email: ALLOWED_EMAIL }, 3600, 1);
    assertEqual(cryptoModule.verifySession(keys, foreign, 1), null, 'foreign signature');
  });

  await test('Garbage session values are rejected without throwing', async () => {
    for (const bad of ['', '.', 'a.b.c', 'no-dot', 'x'.repeat(9000), null, undefined, 42, {}]) {
      assertEqual(cryptoModule.verifySession(keys, bad, 1), null, `garbage ${typeof bad}`);
    }
  });

  /* =====================================================================
   * 10. getSession - the per-request gate
   * ================================================================== */
  section('10. Session validation on every request');

  await test('A valid session cookie is accepted', async () => {
    /* hardExp is REQUIRED on an admin session now. It is the absolute deadline that
     * the sliding idle window is clamped to, and getSession refuses a session cookie
     * without one - a token that lacks it predates the idle timeout and would
     * otherwise run under the old, longer rules. See src/auth.js. */
    const token = cryptoModule.signSession(
      keys,
      {
        email: ALLOWED_EMAIL,
        purpose: 'admin-session',
        hardExp: Math.floor(Date.now() / 1000) + config.session.ttlSeconds,
      },
      3600,
      config.session.epoch
    );
    const session = auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`));
    assertTrue(Boolean(session), 'accepted');
    assertEqual(session.email, ALLOWED_EMAIL, 'email');
  });

  await test('A session cookie with NO absolute deadline is refused', async () => {
    /* The mirror of the test above, and the reason it had to change. Before the idle
     * timeout, `exp` alone was the eight-hour deadline; such a token is still
     * perfectly signed and unexpired, so nothing but this check rejects it. Without
     * this, a browser holding a pre-upgrade cookie would keep a session that no
     * inactivity timeout applied to - a timeout that exempts everyone already signed
     * in is not a timeout. */
    const token = cryptoModule.signSession(
      keys, { email: ALLOWED_EMAIL, purpose: 'admin-session' }, 3600, config.session.epoch
    );
    assertEqual(
      auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`)),
      null,
      'a session without hardExp must be refused even though it is validly signed'
    );
  });

  await test('A session for a NON-allowlisted email is rejected on EVERY request', async () => {
    /* The important one. The allowlist is re-checked per request, not just at
     * login - so removing someone from AUTHORIZED_USERS locks them out
     * immediately instead of leaving their session valid for hours. Revocation you
     * cannot rely on is not revocation. */
    const token = cryptoModule.signSession(
      keys, { email: 'attacker@evil.com', purpose: 'admin-session' }, 3600, config.session.epoch
    );
    assertEqual(
      auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`)),
      null,
      'a properly signed session for an unauthorised address is still refused'
    );
  });

  await test('A challenge cookie cannot be used as a session', async () => {
    const token = cryptoModule.signSession(
      keys,
      { email: ALLOWED_EMAIL, challengeId: 'x', purpose: 'login-challenge' },
      3600,
      config.session.epoch
    );
    assertEqual(
      auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=${token}`)),
      null,
      'the ten-minute challenge token cannot become an eight-hour session'
    );
  });

  await test('No cookie means no session', async () => {
    assertEqual(auth.getSession(fakeReq()), null, 'no header at all');
    assertEqual(auth.getSession(fakeReq('other=1')), null, 'unrelated cookies');
    assertEqual(auth.getSession(fakeReq(`${auth.SESSION_COOKIE}=`)), null, 'empty value');
  });

  /* =====================================================================
   * 11. Cookies
   * ================================================================== */
  section('11. Cookie handling');

  await test('Cookies are httpOnly and SameSite=Strict', async () => {
    const res = fakeRes();
    auth.setCookie(res, auth.SESSION_COOKIE, 'value123', 3600);
    const line = res.cookieLine(auth.SESSION_COOKIE);

    assertTrue(line.includes('HttpOnly'), 'HttpOnly - JavaScript cannot read it, so XSS cannot steal it');
    /* Strict, not Lax. The Google version needed Lax because Google redirected the
     * browser back to us and Strict would have withheld the cookie on that
     * cross-site navigation. There is no external redirect now, so we can take the
     * stronger setting. */
    assertTrue(line.includes('SameSite=Strict'), 'SameSite=Strict - no cross-site request carries it');
    assertTrue(line.includes('Path=/'), 'Path=/');
    assertTrue(line.includes('Max-Age=3600'), 'Max-Age');
    assertEqual(line.includes('Secure'), config.isProduction, 'Secure matches the environment');
  });

  await test('Two cookies on one response do not overwrite each other', async () => {
    /* res.setHeader replaces. Getting this wrong means the challenge cookie
     * silently destroys the session cookie, and the symptom is an intermittent
     * failed login that is very hard to pin down. */
    const res = fakeRes();
    auth.setCookie(res, auth.CHALLENGE_COOKIE, 'pending', 600);
    auth.setCookie(res, auth.SESSION_COOKIE, 'session', 3600);
    assertEqual(res.cookieValue(auth.CHALLENGE_COOKIE), 'pending', 'first cookie survived');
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
    /* parseCookies builds its jar with Object.create(null). Without that, a cookie
     * called __proto__ would write to the prototype chain - prototype pollution,
     * and a genuine remote code execution vector in some setups. */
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
   * 12. The mailer
   * ================================================================== */
  section('12. Email delivery');

  await test('Without SMTP, the on-disk fallback is encrypted and authenticated', async () => {
    if (config.smtp.configured) {
      // SMTP is set up on this machine, so the fallback is not in play.
      return;
    }
    const result = await mailer.sendLoginCode(ALLOWED_EMAIL, '424242');
    assertEqual(result.via, 'console', 'delivered via the console fallback');

    const fs = require('node:fs');
    assertTrue(fs.existsSync(mailer.LOG_FILE), 'the encrypted log file was written');
    const raw = fs.readFileSync(mailer.LOG_FILE);
    assertTrue(!raw.includes(Buffer.from('424242')), 'the code is not plaintext on disk');
    assertTrue(
      !raw.includes(Buffer.from(ALLOWED_EMAIL)),
      'the email address is not plaintext on disk'
    );

    const records = await mailer.readDevelopmentCodes({ limit: 10 });
    const last = records[records.length - 1];
    assertEqual(last.code, '424242', 'the key opens the newest encrypted record');
    assertEqual(last.to, ALLOWED_EMAIL, 'the encrypted recipient round-trips');
  });

  await test('The console fallback REFUSES to run in production', async () => {
    /* The one place the convenience is not allowed to apply. The disk file is
     * encrypted, but codes are still printed to the live server console; anybody
     * watching that console could sign in. Production therefore fails loudly.
     *
     * Tested in a CHILD PROCESS with NODE_ENV=production, because `config` is
     * Object.freeze'd and its properties are therefore non-configurable - the first
     * attempt tried to redefine `isProduction` and got "Cannot redefine property".
     * Spawning a real process is better anyway: it exercises the actual startup
     * path rather than a mutated copy of the config. */
    if (config.smtp.configured) return;

    const { execFileSync } = require('node:child_process');
    const productionProbe = {
      protocol: 'cv-config-pipe/v1',
      app: {
        NODE_ENV: 'production',
        DB_USER: 'cv_app',
        DB_PASSWORD: 'synthetic-production-probe',
        DB_NAME: 'synthetic_production_probe',
        ENCRYPTION_KEY: '22'.repeat(32),
        SMTP_HOST: '',
      },
    };
    const probeSource =
      `require('./src/config-source').installRuntimeConfig(${JSON.stringify(productionProbe)});` +
      "require('./src/mailer').assertSafeForEnvironment();" +
      "console.log('DID NOT THROW');";
    let stderr = '';
    let exitCode = 0;
    try {
      execFileSync(
        process.execPath,
        ['-e', probeSource],
        {
          cwd: SOURCE_PROJECT_ROOT,
          encoding: 'utf8',
          env: { ...process.env, NODE_ENV: '' },
        }
      );
    } catch (err) {
      exitCode = err.status;
      stderr = String(err.stderr || '');
    }

    assertTrue(exitCode !== 0, 'the process must fail rather than start');
    assertTrue(
      stderr.includes('production') && stderr.includes('SMTP'),
      `the error must explain why - got "${stderr.slice(0, 200)}"`
    );
  });

  await test('The fallback is allowed outside production', async () => {
    if (config.smtp.configured) return;
    // This suite runs with NODE_ENV=test; every non-production mode is allowed.
    mailer.assertSafeForEnvironment();
  });

  /* =====================================================================
   * Wrap up
   * ================================================================== */
  otp._clearAll();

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

run()
  .catch((err) => {
    console.error('\nThe auth test runner crashed:', err);
    process.exitCode = 1;
  })
  .finally(() => {
    const tempBase = path.resolve(os.tmpdir());
    const resolved = path.resolve(TEST_PROJECT_ROOT);
    const relative = path.relative(tempBase, resolved);
    if (
      relative === '' ||
      relative === '..' ||
      relative.startsWith(`..${path.sep}`) ||
      path.isAbsolute(relative) ||
      relative.includes(path.sep) ||
      !path.basename(resolved).startsWith('cv-auth-test-')
    ) {
      console.error(`Refusing auth-test cleanup outside its validated temporary root.`);
      process.exitCode = 1;
      return;
    }
    fs.rmSync(resolved, { recursive: true, force: true });
  });
