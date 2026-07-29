/**
 * routes/auth.js
 * ---------------------------------------------------------------------------
 *   GET  /login                the sign-in page (email, then code)
 *   POST /auth/request-code    step 1 - email me a code
 *   POST /auth/verify-code     step 2 - here is the code
 *   POST /auth/cancel          abandon the pending code, use a different address
 *   POST /auth/logout          end the session
 *   GET  /auth/me              who am I
 *   GET  /auth/status          setup diagnostics, safe to expose
 *
 * The security work lives in src/auth.js and src/otp.js. This file is the HTTP
 * plumbing, plus one thing that matters a great deal: deciding what to tell the
 * caller when something fails.
 */

'use strict';

const express = require('express');
const path = require('node:path');
const rateLimit = require('express-rate-limit');

const config = require('../config');
const auth = require('../auth');
const otp = require('../otp');
const audit = require('../audit');

const router = express.Router();

/**
 * A required audit failure is an availability failure, not permission to carry
 * on without evidence. Keep the public message generic while the server log
 * retains the stage and original error for repair.
 */
function auditUnavailable(res, err, extra = {}) {
  console.error(
    `[auth] Required audit ${err.auditStage || 'operation'} failed: ${err.stack || err.message}`
  );
  return res.status(503).json({
    ok: false,
    error:
      'Sign-in security logging is temporarily unavailable. No access was granted; please try again.',
    ...extra,
  });
}

/* ===========================================================================
 * RATE LIMITS
 *
 * These are not decoration - they are load-bearing. A six-digit code has a
 * million possibilities and five attempts, so an attacker's whole strategy is to
 * request many codes. Limiting requests is what turns a one-second brute force
 * into roughly a year. The arithmetic is in src/otp.js.
 * ======================================================================== */

/** Requesting codes. Tight, because this is the limit the maths depends on. */
const requestLimiter = rateLimit({
  windowMs: config.otp.requestWindowMinutes * 60 * 1000,
  limit: config.otp.maxRequestsPerWindow,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    ok: false,
    error: 'Too many code requests from this network. Please wait and try again.',
  },
});

/**
 * Submitting codes. Looser than the request limit, because a real person
 * mistyping twice must not be locked out - and the five-attempt cap in otp.js is
 * the real defence here. This limiter only stops someone hammering the endpoint
 * across many challenges at once.
 */
const verifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 40,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    ok: false,
    error: 'Too many attempts from this network. Please wait and try again.',
  },
});

/* ===========================================================================
 * GET /login
 * ======================================================================== */
router.get('/login', (req, res) => {
  // Already signed in? Do not make them do it again.
  if (auth.getSession(req)) return res.redirect('/');
  res.sendFile(path.join(config.projectRoot, 'public', 'login.html'));
});

/* ===========================================================================
 * POST /auth/request-code
 * ======================================================================== */
router.post('/auth/request-code', requestLimiter, auth.requireSameOrigin, async (req, res) => {
  if (config.auth.allowedHashes.length === 0) {
    /* Fail CLOSED. An empty allowlist means nobody is authorised - it must never
     * be read as "no restrictions". That distinction is the difference between a
     * locked door and an open one, and getting it backwards is a classic
     * misconfiguration.
     *
     * This one IS safe to report plainly: it is a server misconfiguration, not a
     * fact about any particular address, so it leaks nothing. */
    return res.status(503).json({
      ok: false,
      error: 'No accounts are authorised on this server, so nobody can sign in.',
      help: 'Run locally: npm run vault:authorize',
    });
  }

  /* `req` is passed so the audit entry can record the IP address and user agent.
   * Both are encrypted before they are stored - an IP address is personal data,
   * and it is precisely the field an admin would use to identify somebody whose
   * name they cannot read. */
  let outcome;
  try {
    outcome = await auth.requestLoginCode(req.body && req.body.email, req);
  } catch (err) {
    if (!err.auditRequired) throw err;
    auth.clearCookie(res, auth.CHALLENGE_COOKIE);
    return auditUnavailable(res, err, { restart: true });
  }

  if (!outcome.accepted) {
    if (outcome.reason === 'cooldown') {
      return res.status(429).json({
        ok: false,
        error: `A code was just sent. You can request another in ${outcome.cooldownSeconds} seconds.`,
        cooldownSeconds: outcome.cooldownSeconds,
      });
    }
    // A malformed address. Safe to say so - it is about the input, not the account.
    return res.status(422).json({ ok: false, error: outcome.reason });
  }

  auth.setCookie(res, auth.CHALLENGE_COOKIE, outcome.challengeToken, config.otp.ttlSeconds);

  /* THE IDENTICAL RESPONSE, whether or not the address is authorised.
   *
   * Note the careful wording: "if that address is authorised". It does not claim
   * an email was sent. Saying "code sent" for an address that gets nothing would
   * be a lie, and a user who never receives one deserves a message that already
   * hints why.
   *
   * Telling the truth here - "that address is not authorised" - would turn this
   * endpoint into an oracle for the allowlist: type addresses until one is
   * accepted. That would undo the whole point of storing only an HMAC of the
   * address, because the config would be unreadable while the login form handed
   * out the answer. */
  res.json({
    ok: true,
    message:
      'If that address is authorised, a six-digit code is on its way. ' +
      'It expires in ' + Math.round(config.otp.ttlSeconds / 60) + ' minutes.',
    expiresInSeconds: config.otp.ttlSeconds,
    // So the UI can show "resend in Ns" without guessing.
    resendAfterSeconds: config.otp.resendCooldownSeconds,
    // Development only, and stated as such - see /auth/status.
    codeInServerConsole: !config.smtp.configured,
  });
});

/* ===========================================================================
 * POST /auth/verify-code
 * ======================================================================== */
router.post('/auth/verify-code', verifyLimiter, auth.requireSameOrigin, async (req, res) => {
  let outcome;
  try {
    outcome = await auth.verifyLoginCode(req, req.body && req.body.code);
  } catch (err) {
    if (!err.auditRequired) throw err;
    /* The OTP verifier may already have consumed or incremented the challenge.
     * Force a clean restart instead of letting a half-completed login continue. */
    auth.clearCookie(res, auth.CHALLENGE_COOKIE);
    return auditUnavailable(res, err, { restart: true });
  }

  switch (outcome.result) {
    case auth.VERIFY.OK:
      auth.clearCookie(res, auth.CHALLENGE_COOKIE);
      /* Max-Age is the IDLE window, not SESSION_TTL_HOURS.
       *
       * The token's own exp is the idle window too, and each authenticated request
       * slides both forward (auth.slideSession). Leaving Max-Age at eight hours
       * would mean the browser kept sending a cookie the server had already stopped
       * accepting - so an abandoned tab would show a 401 or a redirect loop instead
       * of the login page. Keeping the two in step means the cookie disappears at
       * about the moment it stops working. */
      auth.setCookie(res, auth.SESSION_COOKIE, outcome.sessionToken, config.session.idleSeconds);
      return res.json({ ok: true, redirect: '/' });

    case auth.VERIFY.WRONG_CODE:
      /* Reporting attemptsLeft is a deliberate choice, and it does help an
       * attacker very slightly - they learn when to stop and request a fresh
       * code. It is worth it: without the count, a real person mistyping has no
       * idea they are two guesses from being locked out, and gets a bewildering
       * "code expired" instead. The cap is what provides the security; hiding the
       * number adds almost nothing. */
      return res.status(401).json({
        ok: false,
        error: 'That code is not correct.',
        attemptsLeft: outcome.attemptsLeft,
      });

    case auth.VERIFY.LOCKED:
      return res.status(429).json({
        ok: false,
        error:
          'Too many incorrect attempts. That code has been cancelled - ' +
          'request a new one.',
        restart: true,
      });

    case auth.VERIFY.EXPIRED:
      return res.status(410).json({
        ok: false,
        error: 'That code has expired. Request a new one.',
        restart: true,
      });

    case auth.VERIFY.NOT_ALLOWED:
      /* The code was correct but the address is not authorised. This happens for
       * a probe (a challenge is issued for any address - see auth.js) or if the
       * allowlist changed mid-login.
       *
       * The message is deliberately the same shape as NO_CHALLENGE. Saying "the
       * code was right but you are not allowed" would confirm both that the
       * address is not on the allowlist AND that the attacker had the correct
       * code - two useful facts for the price of one. */
      return res.status(401).json({
        ok: false,
        error: 'That code is not valid. Request a new one.',
        restart: true,
      });

    case auth.VERIFY.NO_CHALLENGE:
    default:
      return res.status(401).json({
        ok: false,
        error: 'No pending code for this browser. Start again.',
        restart: true,
      });
  }
});

/* ===========================================================================
 * POST /auth/cancel  - "use a different address"
 * ======================================================================== */
router.post('/auth/cancel', auth.requireSameOrigin, (req, res) => {
  /* Destroys the pending code rather than just forgetting the cookie. Leaving it
   * alive would mean the address sat in cooldown for no reason, and an already-
   * emailed code stayed valid after the user visibly abandoned it. */
  auth.cancelChallenge(req, res);
  res.json({ ok: true });
});

/* ===========================================================================
 * POST /auth/logout
 *
 * POST, not GET. A GET logout can be triggered by any <img src="/auth/logout">
 * on any page on the internet, and a link prefetcher can sign you out just by
 * hovering.
 * ======================================================================== */
router.post('/auth/logout', auth.requireSameOrigin, async (req, res) => {
  const session = auth.getSession(req);

  /* Clear browser credentials first, and keep these headers on every response
   * even if the required audit write fails. Logging availability must never trap
   * a user inside a session they explicitly asked to end. */
  auth.clearCookie(res, auth.SESSION_COOKIE);
  auth.clearCookie(res, auth.CHALLENGE_COOKIE);

  if (session) {
    console.log(`[auth] ${new Date().toISOString()}  LOGOUT          actor=<encrypted audit field>`);
    /* Recording the END of a session, not just the start, is what makes the log
     * answer "how long was this person signed in?" - and an absent logout is
     * itself informative: the session was abandoned or expired rather than closed. */
    try {
      await audit.recordRequired(
        audit.fromRequest(req, {
          eventType: audit.EVENT.LOGOUT,
          outcome: audit.OUTCOME.OK,
          actor: session.email,
          sessionId: session.jti || null,
        })
      );
    } catch (err) {
      if (!err.auditRequired) throw err;
      return auditUnavailable(res, err, {
        signedOut: true,
        redirect: '/login',
        error:
          'You were signed out, but the security audit checkpoint could not be completed. ' +
          'An administrator must repair logging before further access.',
      });
    }
  }
  res.json({ ok: true, redirect: '/login' });
});

/* ===========================================================================
 * GET /auth/me
 * ======================================================================== */
router.get('/auth/me', (req, res) => {
  const session = auth.getSession(req);
  if (!session) return res.status(401).json({ ok: false, signedIn: false });

  /* THIS ROUTE DELIBERATELY DOES NOT SLIDE THE IDLE WINDOW.
   *
   * It calls auth.getSession directly rather than sitting behind auth.requireLogin,
   * and that distinction is the whole reason the idle timeout works. requireLogin
   * refreshes the token on every request it passes; if this endpoint did the same, a
   * page that polled it to render a countdown would keep resetting the very clock it
   * was displaying, and the session would never expire while a tab was open. An
   * idle timeout defeated by its own progress bar is worse than none, because it
   * looks like it is working.
   *
   * So this is a pure read: it reports the deadline without moving it.
   *
   * Only what the page actually displays. No internal claims, no token material -
   * the browser has no use for them, and every extra field is one more thing that
   * could leak through a screenshot or a copied URL. */
  res.json({
    ok: true,
    signedIn: true,
    email: session.email,
    /* When this session dies if nothing further is requested. The browser uses it to
     * decide when to stop showing a signed-in page. */
    expiresAt: new Date(session.exp * 1000).toISOString(),
    /* The absolute cap, which no amount of activity extends. */
    absoluteExpiresAt: new Date(session.hardExp * 1000).toISOString(),
    idleTimeoutSeconds: config.session.idleSeconds,
  });
});

/* ===========================================================================
 * GET /auth/pending  - is this browser mid-login?
 *
 * Lets the login page restore the "enter your code" step after a refresh, instead
 * of dumping the user back to the email field with a code already in their inbox.
 * ======================================================================== */
router.get('/auth/pending', (req, res) => {
  const email = auth.pendingEmail(req);
  if (!email) return res.json({ ok: true, pending: false });

  /* Returning the address is safe: it only comes from this browser's own signed
   * challenge cookie, so the caller already supplied it a moment ago. It reveals
   * nothing about the allowlist - a probe for an unauthorised address gets a
   * challenge too. */
  res.json({
    ok: true,
    pending: true,
    email,
    resendAfterSeconds: otp.cooldownRemaining(email),
  });
});

/* ===========================================================================
 * GET /auth/status  - diagnostics, safe to expose
 * ======================================================================== */
router.get('/auth/status', (_req, res) => {
  /* Deliberately says WHETHER things are configured and HOW MANY accounts are
   * authorised - never which ones, and never any secret. Enough to debug a broken
   * setup, useless to an attacker. */
  res.json({
    ok: true,
    loginMethod: 'email-code',
    emailConfigured: config.smtp.configured,
    /* True when codes go to the server console instead of an inbox. The login page
     * shows a clear notice when this is on, because otherwise a first-time user
     * waits for an email that is never coming. */
    codeInServerConsole: !config.smtp.configured,
    authorizedAccountCount: config.auth.allowedHashes.length,
    codeLength: 6,
    codeTtlMinutes: Math.round(config.otp.ttlSeconds / 60),
    maxAttempts: config.otp.maxAttempts,
    sessionTtlHours: config.session.ttlSeconds / 3600,
    /* The idle timeout, so the login page can tell the user what to expect before
     * they are signed out mid-task and assume something broke. */
    sessionIdleMinutes: config.session.idleSeconds / 60,
  });
});

module.exports = router;
