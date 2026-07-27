/**
 * otp.js
 * ---------------------------------------------------------------------------
 * Six-digit email login codes: issuing, storing and verifying them.
 *
 * ===========================================================================
 *  THE THREAT, AND THE ARITHMETIC
 * ===========================================================================
 * A six-digit code has 1,000,000 possibilities. That is small. A laptop can try
 * all of them in under a second. So the code's secrecy is NOT what protects the
 * account - three limits are:
 *
 *   1. ATTEMPTS PER CODE - five. On the fifth wrong guess the code is destroyed,
 *      not just rejected. Without this an attacker keeps guessing until they hit.
 *
 *   2. LIFETIME - ten minutes. A code that lived for a day would give an attacker
 *      a day of guessing.
 *
 *   3. RATE LIMIT ON REQUESTS - so an attacker cannot simply ask for a fresh
 *      code every time they burn through five guesses.
 *
 * Work the numbers, because this is the whole security argument:
 *
 *      1,000,000 codes / 5 attempts each  =  200,000 codes needed
 *      at 5 code requests per 15 minutes  =  600,000 minutes
 *                                         =  about 1.1 YEARS of continuous
 *                                            attack for one expected success
 *
 * And every single request is logged. Remove any one of the three limits and that
 * number collapses - drop the attempt cap and it becomes seconds.
 *
 * ===========================================================================
 *  WHY THE CODE IS HASHED AT REST
 * ===========================================================================
 * The store below holds an HMAC of the code, never the code itself. Same
 * reasoning as a password database: a memory dump, a swap file, or a future
 * version that persists this to MySQL should not hand over a set of
 * currently-valid login codes.
 *
 * It is an HMAC rather than a plain hash because six digits is far too little
 * entropy for a bare hash to protect - all million hashes can be precomputed
 * instantly. The key is what makes it meaningful.
 *
 * ===========================================================================
 *  WHY IN-MEMORY, AND WHAT THAT COSTS
 * ===========================================================================
 * Pending codes live in a Map, not the database. Deliberate, with one real
 * downside stated up front:
 *
 *   * Restarting the server discards pending codes. Someone mid-login has to
 *     request another. A minor annoyance, and arguably a feature - nothing
 *     outlives the process.
 *   * It would not work across multiple processes or servers. If this were ever
 *     run behind a load balancer with more than one instance, this Map is the
 *     first thing that would have to move to Redis or MySQL.
 *
 * What it buys: attempt counting and single-use invalidation that are simply
 * correct, with no schema, no migration and no cleanup job. A stateless
 * signed-cookie design cannot count attempts reliably, because the client holds
 * the counter and can always replay an older cookie showing zero.
 */

'use strict';

const crypto = require('node:crypto');
const config = require('./config');
const cryptoModule = require('./crypto');

const keys = config.encryption.keys;

/**
 * emailBlindIndex -> pending challenge
 *
 * Keyed on the BLIND INDEX, not the email address. So even the in-memory store
 * never holds a plaintext address - consistent with the rest of the project,
 * where the authorised email is not supposed to exist in readable form anywhere.
 *
 * @type {Map<string, {codeHash: string, expiresAt: number, attempts: number,
 *                     challengeId: string, requestedAt: number}>}
 */
const pending = new Map();

/**
 * Generate a six-digit code.
 *
 * `crypto.randomInt` is uniform and cryptographically secure. Two wrong ways to
 * do this that are worth naming:
 *
 *   Math.floor(Math.random() * 1000000)
 *     Math.random is a fast PRNG for simulations. It is seeded predictably and
 *     its internal state can be recovered from a handful of outputs - so an
 *     attacker who sees one code can compute the next. A total break.
 *
 *   crypto.randomBytes(3) % 1000000
 *     Modulo bias. 2^24 = 16,777,216 does not divide evenly by 1,000,000, so the
 *     low codes come up slightly more often. randomInt handles the rejection
 *     sampling for you.
 *
 * padStart matters: without it, 42 would become "42" instead of "000042", and a
 * sixth of all codes would be shorter and easier to guess.
 */
function generateCode() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
}

/**
 * Hash a code for storage.
 *
 * The email's blind index is mixed in, which binds the code to the address it was
 * issued for. Without that binding, a code issued for one person could be
 * redeemed for another - you would only need the six digits, not the identity.
 *
 * The separator matters. Concatenating without one means ("12" , "3456") and
 * ("1234", "56") hash identically - a canonicalisation ambiguity. A colon cannot
 * appear in either value here, so it is a safe delimiter.
 */
function hashCode(code, emailBlindIndex) {
  return crypto
    .createHmac('sha256', keys.otp)
    .update(`${emailBlindIndex}:${code}`, 'utf8')
    .digest('hex');
}

/** Drop expired entries. Called on every issue/verify - the Map stays tiny. */
function sweepExpired() {
  const now = Date.now();
  for (const [key, entry] of pending) {
    if (entry.expiresAt <= now) pending.delete(key);
  }
}

/**
 * Issue a code for an email address.
 *
 * @returns {{code: string, challengeId: string, expiresAt: number}}
 *
 * The plaintext code is returned so the caller can email it, and is never stored.
 *
 * ISSUING AGAIN REPLACES THE PREVIOUS CODE. That is deliberate: leaving old codes
 * valid would multiply an attacker's guessing budget by the number of times they
 * could get a code sent. Only the newest code ever works.
 */
function issue(email) {
  sweepExpired();

  const emailBlindIndex = cryptoModule.blindIndex(keys, email);
  const code = generateCode();
  const challengeId = cryptoModule.randomToken(16);
  const expiresAt = Date.now() + config.otp.ttlSeconds * 1000;

  pending.set(emailBlindIndex, {
    codeHash: hashCode(code, emailBlindIndex),
    expiresAt,
    attempts: 0,
    challengeId,
    requestedAt: Date.now(),
  });

  return { code, challengeId, expiresAt };
}

/**
 * How long until this address may request another code?
 *
 * A small cooldown, separate from the IP rate limit. It stops someone hammering
 * "resend" and filling a real person's inbox - the IP limit would not help if the
 * attacker rotates addresses or sits behind a large NAT.
 *
 * @returns {number} seconds remaining, 0 if they may request now
 */
function cooldownRemaining(email) {
  sweepExpired();
  const entry = pending.get(cryptoModule.blindIndex(keys, email));
  if (!entry) return 0;
  const elapsed = (Date.now() - entry.requestedAt) / 1000;
  const remaining = Math.ceil(config.otp.resendCooldownSeconds - elapsed);
  return remaining > 0 ? remaining : 0;
}

/** Verification outcomes. Strings rather than booleans so the caller can log the
 *  specific reason while still telling the user something generic. */
const RESULT = Object.freeze({
  OK: 'ok',
  NO_CHALLENGE: 'no-challenge',
  EXPIRED: 'expired',
  WRONG_CODE: 'wrong-code',
  TOO_MANY_ATTEMPTS: 'too-many-attempts',
  WRONG_CHALLENGE: 'wrong-challenge',
});

/**
 * Verify a submitted code.
 *
 * @param {string} email
 * @param {string} submittedCode
 * @param {string} challengeId  from the browser's signed cookie
 * @returns {{result: string, attemptsLeft?: number}}
 */
function verify(email, submittedCode, challengeId) {
  const emailBlindIndex = cryptoModule.blindIndex(keys, email);

  /* LOOK THE ENTRY UP BEFORE SWEEPING.
   *
   * The sweep used to run first, which meant an expired challenge was deleted
   * before the expiry check below could see it - so EXPIRED was unreachable dead
   * code and the caller always got the vaguer NO_CHALLENGE instead. Functionally
   * similar (both mean "ask for a new code") but the user gets a worse message and
   * the log a less useful reason.
   *
   * Caught by a test that asserted the specific result rather than just "it
   * failed" - which is exactly why assertions should name the outcome they expect. */
  const entry = pending.get(emailBlindIndex);
  sweepExpired();

  if (!entry) return { result: RESULT.NO_CHALLENGE };

  if (entry.expiresAt <= Date.now()) {
    pending.delete(emailBlindIndex);
    return { result: RESULT.EXPIRED };
  }

  /* The challenge id ties this attempt to the browser that asked for the code.
   * Without it, anyone who learned the six digits could redeem them from
   * anywhere. The id lives in a signed, httpOnly cookie, so it cannot be read by
   * page JavaScript or forged.
   *
   * Constant-time, like every other secret comparison in this project. */
  const idsMatch =
    typeof challengeId === 'string' &&
    challengeId.length === entry.challengeId.length &&
    crypto.timingSafeEqual(Buffer.from(challengeId), Buffer.from(entry.challengeId));

  if (!idsMatch) {
    /* Deliberately does NOT count as a failed attempt, and does not destroy the
     * challenge. Otherwise anyone who could guess or spam a challenge id would be
     * able to burn a legitimate user's five attempts and lock them out - a denial
     * of service that needs no knowledge of the code at all. */
    return { result: RESULT.WRONG_CHALLENGE };
  }

  /* COUNT THE ATTEMPT BEFORE CHECKING THE CODE.
   *
   * If the increment came after a successful comparison, a crash or an early
   * return between the two would leave the counter untouched - and an attacker
   * who could reliably trigger that would have unlimited guesses. Charge for the
   * attempt first, then decide. */
  entry.attempts += 1;

  if (entry.attempts > config.otp.maxAttempts) {
    // Destroy it. Rejecting without destroying would leave it guessable forever.
    pending.delete(emailBlindIndex);
    return { result: RESULT.TOO_MANY_ATTEMPTS };
  }

  const submitted = String(submittedCode || '').trim();

  /* Shape check first, so a 700-character "code" is rejected without hashing it.
   * Note this still costs an attempt - it has to, or an attacker could probe the
   * shape check for free. */
  if (!/^\d{6}$/.test(submitted)) {
    return {
      result: RESULT.WRONG_CODE,
      attemptsLeft: config.otp.maxAttempts - entry.attempts,
    };
  }

  const submittedHash = hashCode(submitted, emailBlindIndex);
  const matches = crypto.timingSafeEqual(
    Buffer.from(submittedHash, 'hex'),
    Buffer.from(entry.codeHash, 'hex')
  );

  if (!matches) {
    return {
      result: RESULT.WRONG_CODE,
      attemptsLeft: config.otp.maxAttempts - entry.attempts,
    };
  }

  // SINGLE USE. Delete on success, so the same code can never be replayed.
  pending.delete(emailBlindIndex);
  return { result: RESULT.OK };
}

/** Discard a pending challenge, e.g. when the user goes back to change the address. */
function cancel(email) {
  pending.delete(cryptoModule.blindIndex(keys, email));
}

/** For diagnostics and tests. Never exposes a code or an address. */
function pendingCount() {
  sweepExpired();
  return pending.size;
}

/** Test-only: clears everything. Not reachable over HTTP. */
function _clearAll() {
  pending.clear();
}

module.exports = {
  issue,
  verify,
  cancel,
  cooldownRemaining,
  pendingCount,
  generateCode,
  RESULT,
  _clearAll,
};
