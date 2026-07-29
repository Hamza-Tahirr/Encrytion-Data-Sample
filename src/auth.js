/**
 * auth.js
 * ---------------------------------------------------------------------------
 * Email login codes, restricted to an allowlist whose contents are not readable
 * anywhere in the code or configuration.
 *
 * ===========================================================================
 *  THE FLOW
 * ===========================================================================
 *   1. User types their email        -> POST /auth/request-code
 *   2. If the address is authorised, a six-digit code is generated and emailed.
 *      A signed cookie remembers which challenge this browser is answering.
 *   3. User types the code           -> POST /auth/verify-code
 *   4. Correct -> a signed session cookie. Wrong -> one of five attempts spent.
 *
 * ===========================================================================
 *  WHY NOT GOOGLE SIGN-IN
 * ===========================================================================
 * This replaced an OAuth 2.0 flow. Both are defensible; the trade is worth
 * stating rather than pretending one is simply better:
 *
 *   LOST by moving away from Google:
 *     * Google's own multi-factor auth. A code emailed to an inbox is only as
 *       strong as that inbox - if the mailbox is compromised, so is this.
 *     * A verified `email_verified` claim from a party that actually checked.
 *
 *   GAINED:
 *     * No dependency on an external identity provider, no OAuth client to
 *       register, no consent screen, no client secret to rotate.
 *     * It works for any address, not only Google accounts.
 *     * No third-party script and no redirect to another origin.
 *
 * Both designs share the part that does the actual work here: the hashed
 * allowlist. Neither Google nor an email code decides *who may enter* - the
 * allowlist does, and it is re-checked on every request.
 *
 * ===========================================================================
 *  WHAT PROTECTS A SIX-DIGIT CODE
 * ===========================================================================
 * Not its secrecy - a million possibilities is nothing. Three limits do the work,
 * and the arithmetic is in src/otp.js: five attempts per code, a ten-minute
 * lifetime, and a rate limit on requesting codes. Together they turn a
 * one-second brute force into roughly a year of continuous, fully logged attack.
 */

'use strict';

const crypto = require('node:crypto');
const config = require('./config');
const cryptoModule = require('./crypto');
const otp = require('./otp');
const mailer = require('./mailer');
const audit = require('./audit');
const { validateEmail } = require('./validators');

/* ===========================================================================
 *  AUDIT DURABILITY IS PART OF AUTHORIZATION
 *
 * A valid login operation does not complete unless its audit row commits AND the
 * signed checkpoint outside MySQL advances. Both allowlisted and non-allowlisted
 * code requests await exactly that same work, preserving the response symmetry
 * that prevents allowlist enumeration.
 *
 * Email delivery remains asynchronous because waiting for SMTP would reveal which
 * addresses are allowlisted through response time. A delivery failure is itself
 * written as a required audit event in that background task.
 * ======================================================================== */

const keys = config.encryption.keys;

/* ===========================================================================
 * COOKIES
 * ======================================================================== */

const SESSION_COOKIE = 'cvc_session';
const CHALLENGE_COOKIE = 'cvc_challenge';

/**
 * Parse the Cookie header by hand.
 *
 * A dedicated parser package would work, but this is fifteen lines and removes a
 * dependency from the path that handles every single request. Fewer moving parts
 * in the authentication layer is worth more than the convenience.
 */
function parseCookies(req) {
  const header = req.headers.cookie;
  const jar = Object.create(null); // no prototype, so a cookie named
  if (!header) return jar; // "__proto__" cannot poison anything

  for (const piece of header.split(';')) {
    const eq = piece.indexOf('=');
    if (eq === -1) continue;
    const name = piece.slice(0, eq).trim();
    if (name === '') continue;
    const value = piece.slice(eq + 1).trim();
    try {
      jar[name] = decodeURIComponent(value);
    } catch {
      jar[name] = value; // malformed percent-encoding - keep the raw value
    }
  }
  return jar;
}

/**
 * Set a cookie with the security flags that matter.
 *
 *   httpOnly  - JavaScript cannot read it. This is what stops an XSS bug from
 *               stealing the session outright. Without it, one injected script
 *               ends the game.
 *
 *   SameSite  - Strict now, not Lax. The OAuth version needed Lax because Google
 *               redirected the browser back to us, and Strict would have withheld
 *               the cookie on that cross-site navigation. There is no external
 *               redirect any more, so we can take the stronger setting: the
 *               browser will not attach these cookies to ANY cross-site request,
 *               including a top-level navigation from another domain.
 *
 *   Secure    - HTTPS only. Deliberately OFF in development, because a Secure
 *               cookie is silently DROPPED over http://localhost and you would
 *               spend an hour wondering why login never sticks.
 */
function setCookie(res, name, value, maxAgeSeconds) {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (config.isProduction) parts.push('Secure');

  // Append rather than replace - another cookie may already be queued on this
  // response, and res.setHeader would silently discard it.
  const existing = res.getHeader('Set-Cookie');
  const cookie = parts.join('; ');
  res.setHeader('Set-Cookie', existing ? [].concat(existing, cookie) : cookie);
}

function clearCookie(res, name) {
  // Max-Age=0 plus an empty value is the reliable way to delete a cookie. The
  // Path must match the one it was set with, or the browser keeps the original.
  const parts = [`${name}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
  if (config.isProduction) parts.push('Secure');
  const existing = res.getHeader('Set-Cookie');
  const cookie = parts.join('; ');
  res.setHeader('Set-Cookie', existing ? [].concat(existing, cookie) : cookie);
}

/* ===========================================================================
 * STEP 1 - REQUEST A CODE
 * ======================================================================== */

/**
 * Issue a login code for an email address.
 *
 * ===========================================================================
 *  THE RESPONSE IS THE SAME WHETHER THE ADDRESS IS AUTHORISED OR NOT
 * ===========================================================================
 * This function always resolves. It never tells the caller whether the address
 * was on the allowlist.
 *
 * If it did, the login page would become an oracle for the allowlist: type
 * addresses until one comes back "code sent" and you have found the authorised
 * account. That would undo the entire point of storing only an HMAC of the
 * address - the config would be unreadable while the login form handed the answer
 * to anyone who asked.
 *
 * So an unauthorised address gets the identical message, and no email.
 *
 * TIMING MATTERS TOO. Sending an email takes hundreds of milliseconds; not
 * sending one takes none. That difference alone would leak membership. Two things
 * prevent it:
 *
 *   1. The caller does NOT await the send - see `deliver` below. The function
 *      returns as soon as the code is stored.
 *   2. The work done before returning is identical in both branches: validate,
 *      compute the blind index, check the allowlist.
 *
 * @returns {{accepted: boolean, cooldownSeconds: number, challengeToken: string|null}}
 *          `accepted` is about the FORM (was the address well-formed and are we
 *          not in a cooldown) - never about whether the address is authorised.
 */
async function requestLoginCode(email, req = null) {
  const validated = validateEmail(email);
  if (!validated.ok) {
    return { accepted: false, reason: validated.message, cooldownSeconds: 0, challengeToken: null };
  }
  const address = validated.value;

  /* A per-address cooldown, separate from the IP rate limit. It stops someone
   * hammering "resend" and flooding a real person's inbox - the IP limit would
   * not help an attacker who rotates addresses or sits behind a large NAT.
   *
   * Reported for BOTH authorised and unauthorised addresses, because a cooldown
   * that only applied to real accounts would itself leak membership. */
  const cooling = otp.cooldownRemaining(address);
  if (cooling > 0) {
    return {
      accepted: false,
      reason: 'cooldown',
      cooldownSeconds: cooling,
      challengeToken: null,
    };
  }

  const allowed = cryptoModule.isAllowlisted(keys, address, config.auth.allowedHashes);

  /* Issue a challenge either way.
   *
   * Why bother for an address that can never succeed? Because the browser gets a
   * challenge cookie and lands on the "enter your code" screen in both cases. If
   * only authorised addresses received one, the presence of the cookie - or being
   * sent back to step one - would give the game away. The code for an
   * unauthorised address simply never gets emailed, so nobody can ever supply it.
   *
   * A wasted Map entry that expires in ten minutes is a cheap price for not
   * leaking the allowlist. */
  const challenge = otp.issue(address);

  /* Record the request BEFORE triggering email or returning a challenge token.
   * Both branches write one required entry with the same encrypted personal
   * fields, so audit durability does not become an allowlist timing oracle. */
  try {
    await audit.recordRequired(
      audit.fromRequest(req, {
        eventType: allowed ? audit.EVENT.LOGIN_CODE_REQUESTED : audit.EVENT.LOGIN_CODE_DENIED,
        outcome: allowed ? audit.OUTCOME.OK : audit.OUTCOME.DENIED,
        actor: address,
        detail: allowed
          ? {
              challenge: challenge.challengeId.slice(0, 8),
              ttlMinutes: config.otp.ttlSeconds / 60,
            }
          : { reason: 'not on the allowlist' },
      })
    );
  } catch (err) {
    /* No email has been triggered and no token has been returned. Destroy the
     * in-memory code too, so an audit outage cannot leave an untracked challenge
     * that later becomes a session. */
    otp.cancel(address);
    throw err;
  }

  const stamp = new Date().toISOString();
  if (allowed) {
    console.log(`[auth] ${stamp}  CODE REQUESTED  actor=<encrypted audit field>`);
    /* Fire and forget - deliberately NOT awaited.
     *
     * Two reasons. Timing: awaiting would make an authorised address measurably
     * slower to respond than an unauthorised one, which is the leak this whole
     * function is built to avoid. Robustness: an SMTP server that is slow or down
     * must not hang the HTTP response. */
    setImmediate(() => {
      void mailer
        .sendLoginCode(address, challenge.code)
        .then((info) => {
          console.log(`[auth] ${stamp}  CODE SENT       via ${info.via}`);
        })
        .catch(async (err) => {
          /* The response has already said delivery will occur if this address is
           * authorised, but this user will never receive it. Preserve that failure
           * in the same durable chain. SMTP messages can echo the recipient, so
           * the raw error belongs only in the encrypted audit detail, never the
           * plaintext console. */
          const deliveryErrorClass =
            err && typeof err.code === 'string' ? err.code.slice(0, 40) : 'delivery-error';
          console.error(
            `[auth] ${stamp}  CODE SEND FAILED  actor=<encrypted audit field> ` +
              `(${deliveryErrorClass})\n` +
              `        The user is waiting for a code that will never arrive. ` +
              `Check the SMTP_* settings in the encrypted app vault.`
          );

          try {
            await audit.recordRequired(
              audit.fromRequest(req, {
                eventType: audit.EVENT.LOGIN_CODE_DELIVERY_FAILED,
                outcome: audit.OUTCOME.FAILED,
                actor: address,
                detail: {
                  challenge: challenge.challengeId.slice(0, 8),
                  reason: err && err.message ? String(err.message) : 'unknown delivery failure',
                },
              })
            );
          } catch (auditErr) {
            console.error(
              `[audit] FAILED to record login code delivery failure: ${auditErr.message}`
            );
          }
        });
    });
  } else {
    /* Logged as a warning, not silently dropped. An unauthorised address turning
     * up here is the one signal that somebody is probing the login. */
    console.warn(
      `[auth] ${stamp}  CODE DENIED     actor=<encrypted audit field> - not on the allowlist`
    );
  }

  /* The challenge cookie. Signed, so the browser cannot alter which challenge it
   * is answering, and short-lived to match the code itself. */
  const challengeToken = cryptoModule.signSession(
    keys,
    {
      email: address,
      challengeId: challenge.challengeId,
      purpose: 'login-challenge',
    },
    config.otp.ttlSeconds,
    config.session.epoch
  );

  return { accepted: true, cooldownSeconds: 0, challengeToken };
}

/* ===========================================================================
 * STEP 2 - VERIFY THE CODE
 * ======================================================================== */

/** Verification outcomes the route layer maps to HTTP responses and messages. */
const VERIFY = Object.freeze({
  OK: 'ok',
  NO_CHALLENGE: 'no-challenge',
  EXPIRED: 'expired',
  WRONG_CODE: 'wrong-code',
  LOCKED: 'locked',
  NOT_ALLOWED: 'not-allowed',
});

/**
 * Verify a submitted code and, on success, issue a session.
 *
 * @returns {{result: string, attemptsLeft?: number, email?: string,
 *            sessionToken?: string}}
 */
async function verifyLoginCode(req, submittedCode) {
  const challengeToken = parseCookies(req)[CHALLENGE_COOKIE];
  if (!challengeToken) {
    await audit.recordRequired(
      audit.fromRequest(req, {
        eventType: audit.EVENT.LOGIN_DENIED,
        outcome: audit.OUTCOME.DENIED,
        detail: { reason: 'no challenge cookie' },
      })
    );
    return { result: VERIFY.NO_CHALLENGE };
  }

  const challenge = cryptoModule.verifySession(keys, challengeToken, config.session.epoch);
  if (!challenge || challenge.purpose !== 'login-challenge') {
    /* Either forged, or the ten minutes elapsed. The purpose check matters: the
     * session cookie is signed with the same key, so without it a valid session
     * token could be presented here as a challenge. */
    await audit.recordRequired(
      audit.fromRequest(req, {
        eventType: audit.EVENT.LOGIN_DENIED,
        outcome: audit.OUTCOME.DENIED,
        detail: { reason: 'invalid, expired, or wrong-purpose challenge token' },
      })
    );
    return { result: VERIFY.NO_CHALLENGE };
  }

  const outcome = otp.verify(challenge.email, submittedCode, challenge.challengeId);

  switch (outcome.result) {
    case otp.RESULT.NO_CHALLENGE:
    case otp.RESULT.WRONG_CHALLENGE:
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGIN_DENIED,
          outcome: audit.OUTCOME.DENIED,
          actor: challenge.email,
          detail: {
            reason:
              outcome.result === otp.RESULT.WRONG_CHALLENGE
                ? 'challenge identifier mismatch'
                : 'challenge is no longer active',
          },
        })
      );
      return { result: VERIFY.NO_CHALLENGE };
    case otp.RESULT.EXPIRED:
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGIN_CODE_EXPIRED,
          outcome: audit.OUTCOME.FAILED,
          actor: challenge.email,
        })
      );
      return { result: VERIFY.EXPIRED };
    case otp.RESULT.TOO_MANY_ATTEMPTS:
      console.warn(
        `[auth] ${new Date().toISOString()}  CODE LOCKED     actor=<encrypted audit field> ` +
          `- ${config.otp.maxAttempts} wrong attempts, challenge destroyed`
      );
      /* The most important login event to have a durable record of. Five wrong
       * codes against one address is either a person fat-fingering, or the visible
       * end of a brute-force attempt - and the IP is the only way to tell. */
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGIN_CODE_LOCKED,
          outcome: audit.OUTCOME.DENIED,
          actor: challenge.email,
          detail: { maxAttempts: config.otp.maxAttempts, challengeDestroyed: true },
        })
      );
      return { result: VERIFY.LOCKED };
    case otp.RESULT.WRONG_CODE:
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGIN_BAD_CODE,
          outcome: audit.OUTCOME.FAILED,
          actor: challenge.email,
          detail: { attemptsLeft: outcome.attemptsLeft },
        })
      );
      return { result: VERIFY.WRONG_CODE, attemptsLeft: outcome.attemptsLeft };
    case otp.RESULT.OK:
      break;
    default:
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGIN_DENIED,
          outcome: audit.OUTCOME.FAILED,
          actor: challenge.email,
          detail: { reason: 'unrecognised OTP verification outcome' },
        })
      );
      return { result: VERIFY.NO_CHALLENGE };
  }

  /* THE CODE WAS CORRECT. Check the allowlist again anyway.
   *
   * Not paranoia - necessary. A challenge is issued for unauthorised addresses
   * too (see requestLoginCode for why), so a correct code is not on its own
   * permission to enter. And the allowlist may have changed during the ten
   * minutes the code was alive.
   *
   * Without this line, the anti-enumeration measure would have opened a hole:
   * anyone who somehow obtained the code for an unauthorised address would be let
   * in. Belt and braces where the two features meet. */
  if (!cryptoModule.isAllowlisted(keys, challenge.email, config.auth.allowedHashes)) {
    console.warn(
      `[auth] ${new Date().toISOString()}  LOGIN DENIED    actor=<encrypted audit field> ` +
        `- correct code but not on the allowlist`
    );
    /* Somebody had a VALID code for an address that is not authorised. That is
     * either the allowlist changing mid-session or something genuinely wrong, and
     * it must be impossible to lose. */
    await audit.recordRequired(
      audit.fromRequest(req, {
        eventType: audit.EVENT.LOGIN_DENIED,
        outcome: audit.OUTCOME.DENIED,
        actor: challenge.email,
        detail: { reason: 'correct code but not on the allowlist' },
      })
    );
    return { result: VERIFY.NOT_ALLOWED };
  }

  /* TWO DEADLINES, SET HERE, ONCE.
   *
   * `hardExp` is the absolute one - now + SESSION_TTL_HOURS - and it is the only
   * place it is ever computed. Every later refresh carries this exact number
   * forward, so the eight-hour cap is anchored to the LOGIN and cannot drift
   * forward one request at a time.
   *
   * The token's own `exp` is the short idle window (SESSION_IDLE_MINUTES), so an
   * abandoned session dies minutes after the last request rather than hours after
   * the login. signSession clamps the idle window to hardExp, which matters for the
   * last few minutes of a long session: without the clamp a request at 7h59m would
   * push exp past the absolute cap. */
  const sessionToken = cryptoModule.signSession(
    keys,
    {
      email: challenge.email,
      purpose: 'admin-session',
      hardExp: Math.floor(Date.now() / 1000) + config.session.ttlSeconds,
    },
    config.session.idleSeconds,
    config.session.epoch
  );

  /* Recover the session's `jti` by verifying the token we just signed.
   *
   * signSession() generates the jti internally and returns only the token, so this
   * is how the id becomes visible to us. It looks redundant - verifying something
   * we signed a line ago - but it costs one HMAC and it means the audit log and the
   * cookie carry THE SAME identifier by construction rather than by two parallel
   * pieces of code that could drift apart. That identifier is what lets
   * `npm run audit:show --sessions` group everything one login went on to do. */
  const issued = cryptoModule.verifySession(keys, sessionToken, config.session.epoch);
  const sessionId = issued ? issued.jti : null;

  /* Do not let this token reach the route until the LOGIN_OK entry and its
   * external signed checkpoint are both durable. The route awaits this function
   * before setting the session cookie. */
  await audit.recordRequired(
    audit.fromRequest(req, {
      eventType: audit.EVENT.LOGIN_OK,
      outcome: audit.OUTCOME.OK,
      actor: challenge.email,
      sessionId,
      detail: { sessionTtlHours: config.session.ttlSeconds / 3600 },
    })
  );

  console.log(`[auth] ${new Date().toISOString()}  LOGIN OK        actor=<encrypted audit field>`);

  return { result: VERIFY.OK, email: challenge.email, sessionToken, sessionId };
}

/** Abandon a pending challenge - "use a different address". */
function cancelChallenge(req, res) {
  const challengeToken = parseCookies(req)[CHALLENGE_COOKIE];
  if (challengeToken) {
    const challenge = cryptoModule.verifySession(keys, challengeToken, config.session.epoch);
    if (challenge && challenge.purpose === 'login-challenge') {
      otp.cancel(challenge.email);
    }
  }
  clearCookie(res, CHALLENGE_COOKIE);
}

/**
 * The email a pending challenge is for, so the code screen can display it.
 * Returns null when there is no valid challenge.
 */
function pendingEmail(req) {
  const token = parseCookies(req)[CHALLENGE_COOKIE];
  if (!token) return null;
  const challenge = cryptoModule.verifySession(keys, token, config.session.epoch);
  if (!challenge || challenge.purpose !== 'login-challenge') return null;
  return challenge.email;
}

/* ===========================================================================
 * SESSIONS AND MIDDLEWARE
 * ======================================================================== */

/** Read the session from the request, or null. */
function getSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const claims = cryptoModule.verifySession(keys, token, config.session.epoch);
  if (!claims || claims.purpose !== 'admin-session') return null;

  /* An admin session MUST carry an absolute deadline.
   *
   * verifySession enforces hardExp when it is present but tolerates its absence,
   * because the challenge token has no use for one. For a session cookie its absence
   * means the token predates the idle-timeout change - issued when `exp` alone was
   * the eight-hour deadline - and honouring it would mean silently running one
   * session under the old, longer rules while every other session used the new ones.
   *
   * Rejecting logs those holders out once, at the deploy, and they sign in again.
   * That is the correct trade: a timeout that applies to everybody except the people
   * who were already signed in is not a timeout. */
  if (typeof claims.hardExp !== 'number') {
    console.warn(
      '[auth] Session rejected: no absolute deadline (hardExp). Issued before the ' +
        'idle timeout existed - signing in again is all that is needed.'
    );
    return null;
  }

  /* Re-check the allowlist on EVERY request, not just at login.
   *
   * This is what makes removing someone from AUTHORIZED_USERS take effect within
   * one request, instead of leaving their existing session valid until it expires
   * hours later. Revocation you cannot rely on is not revocation. */
  if (!cryptoModule.isAllowlisted(keys, claims.email, config.auth.allowedHashes)) {
    console.warn(
      '[auth] Session rejected for actor=<encrypted audit field> - no longer on the allowlist.'
    );
    return null;
  }

  return claims;
}

/**
 * The gate. Everything except the login flow and the health check sits behind it.
 *
 * Answers HTML requests with a redirect to the login page, and API requests with
 * a 401 JSON body. A fetch() call choking on an HTML login page is a needlessly
 * confusing way to discover you are logged out.
 */
/**
 * How stale a token must be before a request bothers re-issuing it.
 *
 * Without a floor, a page that fires six parallel fetches produces six Set-Cookie
 * headers carrying six different tokens, and whichever response the browser
 * processes last wins - harmless but wasteful, and it makes the audit log and the
 * network tab needlessly noisy.
 *
 * 30 seconds is safe because it is far smaller than the idle window it protects: a
 * user who is active at all refreshes at least every 30s of activity, so the
 * effective timeout is still SESSION_IDLE_MINUTES and never less. If the two numbers
 * were ever comparable, a busy user could be logged out mid-task - which is why this
 * is asserted against the configured window below rather than left as a bare
 * constant.
 */
const SESSION_REFRESH_AFTER_SECONDS = 30;

if (config.session.idleSeconds <= SESSION_REFRESH_AFTER_SECONDS * 2) {
  throw new Error(
    `SESSION_IDLE_MINUTES is too small: the idle window is ${config.session.idleSeconds}s ` +
      `but sessions are only refreshed after ${SESSION_REFRESH_AFTER_SECONDS}s of age, so an ` +
      'active user could be logged out mid-request. Use at least 2 minutes.'
  );
}

/**
 * Slide the idle window forward - the whole idle-timeout mechanism.
 *
 * The session is a stateless signed token, so "last seen" cannot be recorded
 * anywhere; the only way to express it is to re-mint the token with a later `exp`
 * and let the old one die on its own. That is what makes this work with no session
 * store, and it is also why the cookie's Max-Age tracks the idle window: the browser
 * then drops the cookie at roughly the same moment the server would stop accepting
 * it, so a returning user gets the login page rather than a puzzling 401.
 *
 * `hardExp` and `jti` are carried through unchanged. The first keeps the absolute
 * cap anchored to the login; the second keeps every request of one session grouped
 * under one identifier in the audit log.
 */
function slideSession(res, claims) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (nowSeconds - claims.iat < SESSION_REFRESH_AFTER_SECONDS) return;

  /* Already at the absolute cap - there is nothing left to extend, and re-issuing
   * would only produce a token identical in lifetime to the one presented. */
  if (claims.hardExp - nowSeconds <= 1) return;

  const refreshed = cryptoModule.signSession(
    keys,
    {
      email: claims.email,
      purpose: 'admin-session',
      hardExp: claims.hardExp,
      jti: claims.jti,
    },
    config.session.idleSeconds,
    config.session.epoch
  );

  setCookie(
    res,
    SESSION_COOKIE,
    refreshed,
    Math.min(config.session.idleSeconds, claims.hardExp - nowSeconds)
  );
}

function requireLogin(req, res, next) {
  const session = getSession(req);
  if (session) {
    req.user = session;
    /* Before next(), so that a handler which ends the response cannot skip it. */
    slideSession(res, session);
    return next();
  }

  /* Decide whether the caller wants JSON or a page.
   *
   * NOTE `req.originalUrl`, NOT `req.path`. Inside a router mounted at a prefix,
   * `req.path` is only the part AFTER the mount point - so for /api/submissions it
   * is just "/". Checking req.path for an "/api/" prefix therefore never matches,
   * and every API call gets a redirect to the login page instead of a 401. A
   * fetch() then receives HTML where it expected JSON, and the error surfaces
   * somewhere completely unrelated. This was a real bug here.
   *
   * The Accept header settles the rest: a browser navigating to a page sends
   * "text/html", while fetch() defaults to "* / *". */
  const fullPath = req.originalUrl || req.url || '';
  const isApiCall =
    fullPath.startsWith('/api/') && !(req.headers.accept || '').includes('text/html');

  if (isApiCall) {
    return res.status(401).json({
      ok: false,
      error: 'Not signed in.',
      loginUrl: '/login',
    });
  }
  return res.redirect('/login');
}

/**
 * Reject state-changing requests that did not originate from our own pages.
 *
 * `SameSite=Strict` on the session cookie already means the browser will not
 * attach it to any cross-site request, so this is a second, independent layer. It
 * costs nothing and covers a browser that mishandles SameSite, or a future change
 * that loosens the cookie policy without anyone noticing.
 *
 * `Sec-Fetch-Site` is set by the browser and cannot be forged by page JavaScript.
 * When it is absent (an older browser, or a deliberate API client such as the
 * test suite) we fall back to checking Origin.
 */
function requireSameOrigin(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }

  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') {
    return res.status(403).json({ ok: false, error: 'Cross-site request refused.' });
  }

  const origin = req.headers.origin;
  if (origin) {
    const expected = `${req.protocol}://${req.headers.host}`;
    if (origin !== expected) {
      return res.status(403).json({ ok: false, error: 'Origin mismatch.' });
    }
  }

  return next();
}

module.exports = {
  SESSION_COOKIE,
  CHALLENGE_COOKIE,
  VERIFY,

  parseCookies,
  setCookie,
  clearCookie,

  requestLoginCode,
  verifyLoginCode,
  cancelChallenge,
  pendingEmail,

  getSession,
  slideSession,
  requireLogin,
  requireSameOrigin,
  SESSION_REFRESH_AFTER_SECONDS,
};
