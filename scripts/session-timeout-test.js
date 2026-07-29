#!/usr/bin/env node
/**
 * scripts/session-timeout-test.js
 * ---------------------------------------------------------------------------
 * Regression tests for the two session deadlines: the sliding IDLE window and the
 * absolute cap it is clamped to.
 *
 *     node scripts/session-timeout-test.js
 *
 * Like scripts/security-test.js this suite never connects to MySQL, never loads or
 * writes .env, and uses only synthetic keys. It therefore needs no launcher and no
 * key store - which is the point, because it must be runnable when those are the
 * things being changed.
 *
 * ===========================================================================
 *  WHY THIS FILE EXISTS
 * ===========================================================================
 * An adversarial review of this codebase found that the properties the session
 * design leans on hardest had no regression test at all - so a change that quietly
 * removed the timeout, or let a sliding session extend past its absolute cap, would
 * land green. These are exactly the bugs that are invisible in review (a token still
 * works, a page still loads) and only surface as "why was that account still signed
 * in three days later".
 *
 * The timing tests use REAL elapsed time rather than a faked clock, because the
 * behaviour under test is entirely about wall-clock comparisons inside
 * verifySession. Faking Date.now would test the fake. They are kept to a couple of
 * seconds by using deliberately tiny windows.
 */

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const cryptoModule = require('../src/crypto');

const EPOCH = 7;
const results = [];

function check(name, fn) {
  try {
    fn();
    results.push([true, name]);
  } catch (err) {
    results.push([false, name, err.message]);
  }
}

async function checkAsync(name, fn) {
  try {
    await fn();
    results.push([true, name]);
  } catch (err) {
    results.push([false, name, err.message]);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nowSec = () => Math.floor(Date.now() / 1000);

/** A key ring from a synthetic master. Never the real key. */
function ring(label) {
  return cryptoModule.createKeyRing(
    crypto.createHash('sha256').update(`session-timeout-test/${label}`).digest('hex')
  );
}

const keys = ring('primary');

(async () => {
  /* --- the idle window is what sets exp ------------------------------- */

  check('exp is the idle window, not the absolute cap', () => {
    const hardExp = nowSec() + 8 * 3600;
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp },
      300,
      EPOCH
    );
    const claims = cryptoModule.verifySession(keys, token, EPOCH);
    assert.ok(claims, 'token should verify');
    const lifetime = claims.exp - claims.iat;
    assert.equal(lifetime, 300, `expected a 300s lifetime, got ${lifetime}`);
    assert.equal(claims.hardExp, hardExp, 'hardExp must be carried verbatim');
  });

  /* --- THE CLAMP: a slide cannot push exp past the absolute cap -------- */

  check('exp is clamped to hardExp when the idle window would overshoot it', () => {
    /* The realistic case: a session in its last minute, refreshed by a request. A
     * five-minute idle window would carry it four minutes past the eight-hour cap. */
    const hardExp = nowSec() + 60;
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp },
      300,
      EPOCH
    );
    const claims = cryptoModule.verifySession(keys, token, EPOCH);
    assert.ok(claims, 'token should verify');
    assert.equal(claims.exp, hardExp, `exp ${claims.exp} must equal hardExp ${hardExp}`);
    assert.ok(claims.exp - claims.iat <= 61, 'clamped lifetime must be about 60s');
  });

  check('repeated slides never move hardExp forward', () => {
    const hardExp = nowSec() + 120;
    let claims = { email: 'a@example.com', purpose: 'admin-session', hardExp, jti: undefined };
    /* Twenty refreshes, each asking for a five-minute window. If the cap were
     * extendable at all, this is the loop that would reveal it. */
    for (let i = 0; i < 20; i += 1) {
      const token = cryptoModule.signSession(
        keys,
        { email: claims.email, purpose: 'admin-session', hardExp: claims.hardExp, jti: claims.jti },
        300,
        EPOCH
      );
      claims = cryptoModule.verifySession(keys, token, EPOCH);
      assert.ok(claims, `refresh ${i} should verify`);
    }
    assert.equal(claims.hardExp, hardExp, 'hardExp drifted across refreshes');
    assert.equal(claims.exp, hardExp, 'exp must sit at the cap, not beyond it');
  });

  /* --- jti survives a slide, so the audit log can still group a session -- */

  check('jti is preserved across a refresh', () => {
    const hardExp = nowSec() + 3600;
    const first = cryptoModule.verifySession(
      keys,
      cryptoModule.signSession(keys, { email: 'a@example.com', purpose: 'admin-session', hardExp }, 300, EPOCH),
      EPOCH
    );
    const second = cryptoModule.verifySession(
      keys,
      cryptoModule.signSession(
        keys,
        { email: 'a@example.com', purpose: 'admin-session', hardExp, jti: first.jti },
        300,
        EPOCH
      ),
      EPOCH
    );
    assert.equal(second.jti, first.jti, 'a refresh must not mint a new session id');
    assert.match(first.jti, /^[0-9a-f]{16}$/, 'jti shape');
  });

  check('a malformed jti is replaced rather than trusted', () => {
    const hardExp = nowSec() + 3600;
    const claims = cryptoModule.verifySession(
      keys,
      cryptoModule.signSession(
        keys,
        { email: 'a@example.com', purpose: 'admin-session', hardExp, jti: 'not-a-jti; DROP' },
        300,
        EPOCH
      ),
      EPOCH
    );
    assert.notEqual(claims.jti, 'not-a-jti; DROP');
    assert.match(claims.jti, /^[0-9a-f]{16}$/, 'a fresh jti should have been generated');
  });

  /* --- the idle window actually expires ------------------------------- */

  await checkAsync('a session expires once the idle window lapses', async () => {
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp: nowSec() + 3600 },
      1,
      EPOCH
    );
    assert.ok(cryptoModule.verifySession(keys, token, EPOCH), 'should be valid immediately');
    await sleep(2100);
    assert.equal(
      cryptoModule.verifySession(keys, token, EPOCH),
      null,
      'an idle token must stop verifying'
    );
  });

  await checkAsync('a refresh issued before the lapse keeps the session alive', async () => {
    /* MARGINS MATTER HERE, and getting them wrong makes this test flaky rather than
     * wrong - which is worse, because a suite that fails one run in three gets
     * re-run until it passes instead of read.
     *
     * All the deadlines are integer seconds (Math.floor of the epoch millis), so a
     * token signed at T and checked at T+d can see a difference of either floor(d) or
     * floor(d)+1 depending only on where T fell inside its second. An earlier version
     * of this test refreshed with a 2s window and checked 1.4s later; when the
     * fractional part of T was near 0.5 the refreshed exp landed exactly ON
     * nowSeconds, and `exp <= nowSeconds` correctly rejected it.
     *
     * So the refreshed window is made much longer than the elapsed time rather than
     * marginally longer: 6s of window against 1.6s of waiting cannot straddle a
     * second boundary either way. */
    const hardExp = nowSec() + 3600;
    const originalToken = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp },
      2,
      EPOCH
    );
    const first = cryptoModule.verifySession(keys, originalToken, EPOCH);
    assert.ok(first, 'the original token should verify');

    await sleep(1000);
    /* The slide, exactly as src/auth.js slideSession performs it. */
    const refreshedToken = cryptoModule.signSession(
      keys,
      { email: first.email, purpose: 'admin-session', hardExp, jti: first.jti },
      6,
      EPOCH
    );
    await sleep(1600);

    /* Both halves matter. The original must be DEAD - otherwise a refresh would be
     * handing out an extra valid token rather than replacing one, and every slide
     * across a long session would leave another usable cookie behind. The refreshed
     * one must be ALIVE - otherwise the slide achieved nothing. */
    assert.equal(
      cryptoModule.verifySession(keys, originalToken, EPOCH),
      null,
      'the pre-refresh token must have expired on its own schedule'
    );
    assert.ok(
      cryptoModule.verifySession(keys, refreshedToken, EPOCH),
      'the refreshed token should still be valid'
    );
  });

  /* --- the absolute cap is enforced on the way IN, not just at signing -- */

  check('a token whose hardExp has passed is rejected even if exp is in the future', () => {
    /* Forged by signing directly with a hardExp in the past and an exp in the
     * future. signSession's clamp cannot produce this, which is exactly why
     * verifySession has to check it independently - a token minted by an older or
     * buggier build would otherwise be honoured for its full idle window. */
    const nowSeconds = nowSec();
    const payload = {
      email: 'a@example.com',
      purpose: 'admin-session',
      hardExp: nowSeconds - 5,
      iat: nowSeconds,
      exp: nowSeconds + 300,
      epoch: EPOCH,
      jti: crypto.randomBytes(8).toString('hex'),
    };
    const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const mac = crypto.createHmac('sha256', keys.session).update(body).digest();
    const token = `${body}.${mac.toString('base64url')}`;
    assert.equal(
      cryptoModule.verifySession(keys, token, EPOCH),
      null,
      'an expired absolute cap must reject the token'
    );
  });

  check('a non-numeric hardExp is rejected, not ignored', () => {
    const nowSeconds = nowSec();
    for (const bad of ['9999999999', null, {}, true]) {
      const payload = {
        email: 'a@example.com',
        purpose: 'admin-session',
        hardExp: bad,
        iat: nowSeconds,
        exp: nowSeconds + 300,
        epoch: EPOCH,
        jti: crypto.randomBytes(8).toString('hex'),
      };
      const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
      const mac = crypto.createHmac('sha256', keys.session).update(body).digest();
      assert.equal(
        cryptoModule.verifySession(keys, `${body}.${mac.toString('base64url')}`, EPOCH),
        null,
        `hardExp=${JSON.stringify(bad)} must be rejected`
      );
    }
  });

  /* --- nothing above weakened the existing guarantees ------------------ */

  check('a refreshed token is still rejected under a different key', () => {
    const hardExp = nowSec() + 3600;
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp },
      300,
      EPOCH
    );
    assert.equal(
      cryptoModule.verifySession(ring('wrong-key'), token, EPOCH),
      null,
      'a different master key must not verify'
    );
  });

  check('a refreshed token is still rejected under a different epoch', () => {
    const hardExp = nowSec() + 3600;
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', purpose: 'admin-session', hardExp },
      300,
      EPOCH
    );
    assert.equal(
      cryptoModule.verifySession(keys, token, EPOCH + 1),
      null,
      'bumping the epoch must still revoke everything'
    );
  });

  check('the challenge token still works without a hardExp', () => {
    /* The login challenge has no absolute cap and must not be forced to invent one -
     * verifySession tolerates the claim being absent. */
    const token = cryptoModule.signSession(
      keys,
      { email: 'a@example.com', challengeId: 'abc', purpose: 'login-challenge' },
      600,
      EPOCH
    );
    const claims = cryptoModule.verifySession(keys, token, EPOCH);
    assert.ok(claims, 'a challenge token must still verify');
    assert.equal(claims.purpose, 'login-challenge');
    assert.equal('hardExp' in claims, false, 'no cap should have been invented');
  });

  /* --- report --------------------------------------------------------- */

  const tty = process.stdout.isTTY;
  const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
  const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);

  let failed = 0;
  console.log('');
  for (const [ok, name, message] of results) {
    if (ok) {
      console.log(`${green('PASS')}  ${name}`);
    } else {
      failed += 1;
      console.log(`${red('FAIL')}  ${name}`);
      console.log(`      ${message}`);
    }
  }
  console.log('');
  console.log(
    `session-timeout-test: ${results.length - failed}/${results.length} checks passed; ` +
      'no DB, no .env, synthetic keys only'
  );
  console.log('');
  process.exitCode = failed === 0 ? 0 : 1;
})().catch((err) => {
  console.error(`session-timeout-test crashed: ${err.message}`);
  process.exitCode = 1;
});
