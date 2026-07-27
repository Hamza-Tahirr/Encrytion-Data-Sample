/**
 * routes/auth.js
 * ---------------------------------------------------------------------------
 *   GET  /login                    the sign-in page
 *   GET  /auth/google              start the flow (redirects to Google)
 *   GET  /auth/google/callback     Google sends the user back here
 *   POST /auth/logout              end the session
 *   GET  /auth/me                  who am I (shown on the form's session bar)
 *
 * The security work lives in src/auth.js. This file is the HTTP plumbing around
 * it, plus one thing that matters a great deal: deciding what to tell the user
 * when a login fails.
 */

'use strict';

const express = require('express');
const path = require('node:path');
const rateLimit = require('express-rate-limit');

const config = require('../config');
const auth = require('../auth');

const router = express.Router();

/**
 * Rate limit the login flow.
 *
 * A login endpoint is the most attacked URL on any site. Even though ours accepts
 * no password to guess, an unlimited flow can still be used to hammer Google's
 * token endpoint via us, or to fill the log with noise until the real denied
 * attempt is buried. Twenty attempts per ten minutes is far more than a person
 * needs and far less than a script wants.
 */
const loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { ok: false, error: 'Too many sign-in attempts. Please wait and try again.' },
});

/* ===========================================================================
 * GET /login
 * ======================================================================== */
router.get('/login', (req, res) => {
  // Already signed in? Do not make them do it again.
  if (auth.getSession(req)) return res.redirect('/admin');

  res.sendFile(path.join(config.projectRoot, 'public', 'login.html'));
});

/* ===========================================================================
 * GET /auth/google  - begin
 * ======================================================================== */
router.get('/auth/google', loginLimiter, (req, res) => {
  if (!config.google.configured) {
    /* Google credentials are missing. Say so precisely, because the alternative
     * is a redirect to Google that fails with `invalid_client` and sends the
     * reader hunting in entirely the wrong place. */
    return res.status(503).json({
      ok: false,
      error: 'Google Sign-In is not configured on this server.',
      missing: [
        config.google.clientId === '' ? 'GOOGLE_CLIENT_ID' : null,
        config.google.clientSecret === '' ? 'GOOGLE_CLIENT_SECRET' : null,
      ].filter(Boolean),
      help: 'See SETUP-GOOGLE-LOGIN.md in the project root.',
    });
  }

  if (config.auth.allowedHashes.length === 0) {
    /* Fail CLOSED. An empty allowlist means nobody is authorised - it must never
     * be read as "no restrictions". That distinction is the difference between a
     * locked door and an open one, and getting it backwards is a classic
     * misconfiguration. */
    return res.status(503).json({
      ok: false,
      error: 'No accounts are authorised on this server, so nobody can sign in.',
      help: 'Run:  npm run authorize -- your@email.com',
    });
  }

  const url = auth.beginGoogleLogin(res);
  res.redirect(url);
});

/* ===========================================================================
 * GET /auth/google/callback  - finish
 * ======================================================================== */
router.get('/auth/google/callback', loginLimiter, async (req, res) => {
  /* Google reports user-side failures here, e.g. the person pressed Cancel on
   * the consent screen. That is not an error worth logging loudly. */
  if (req.query.error) {
    console.warn(`[auth] Google returned error: ${req.query.error}`);
    return res.redirect('/login?error=cancelled');
  }

  try {
    await auth.completeGoogleLogin(req, res, {
      code: req.query.code,
      state: req.query.state,
    });
    return res.redirect('/');
  } catch (err) {
    /* WHAT THE USER IS TOLD vs WHAT WE RECORD.
     *
     * The log gets the real reason - state mismatch, bad signature, expired
     * token, wrong audience. That is what you need at 2am.
     *
     * The browser gets a short code from a fixed set. Two reasons:
     *
     *   1. Detailed authentication errors are a gift to an attacker. "Issuer
     *      mismatch" versus "not on the allowlist" tells them exactly how far
     *      they got and what to change next.
     *
     *   2. The redirect only ever carries a code from a list we control, never
     *      text from the error. Echoing an error message into a URL that renders
     *      on a page is a straightforward reflected-XSS route. Fixed codes make
     *      that impossible by construction.
     */
    console.error(`[auth] Login failed: ${err.message}`);

    if (err.code === 'NOT_ALLOWLISTED') {
      // The one case where being specific is right: the person needs to know
      // their account is not authorised, or they will keep retrying forever.
      return res.redirect('/login?error=denied');
    }
    return res.redirect('/login?error=failed');
  }
});

/* ===========================================================================
 * POST /auth/logout
 *
 * POST, not GET. A GET logout can be triggered by any <img src="/auth/logout">
 * on any page on the internet, which is a petty but real nuisance. It also means
 * a link prefetcher can sign you out just by hovering.
 * ======================================================================== */
router.post('/auth/logout', auth.requireSameOrigin, (req, res) => {
  const session = auth.getSession(req);
  if (session) {
    console.log(`[auth] ${new Date().toISOString()}  LOGOUT         ${session.email}`);
  }
  auth.clearCookie(res, auth.SESSION_COOKIE);
  res.json({ ok: true, redirect: '/login' });
});

/* ===========================================================================
 * GET /auth/me
 * ======================================================================== */
router.get('/auth/me', (req, res) => {
  const session = auth.getSession(req);
  if (!session) {
    return res.status(401).json({ ok: false, signedIn: false });
  }
  /* Only what the page actually displays. No `sub`, no token material - the
   * browser has no use for them, and every extra field is one more thing that
   * could leak through a screenshot or a copied URL. */
  res.json({
    ok: true,
    signedIn: true,
    email: session.email,
    name: session.name,
    expiresAt: new Date(session.exp * 1000).toISOString(),
  });
});

/* ===========================================================================
 * GET /auth/status  - diagnostics, safe to expose
 * ======================================================================== */
router.get('/auth/status', (_req, res) => {
  /* Deliberately says WHETHER things are configured and HOW MANY accounts are
   * authorised - never which ones, and never any secret. Enough to debug a
   * broken setup, useless to an attacker. */
  res.json({
    ok: true,
    googleConfigured: config.google.configured,
    authorizedAccountCount: config.auth.allowedHashes.length,
    redirectUri: config.google.redirectUri,
    sessionTtlHours: config.session.ttlSeconds / 3600,
  });
});

module.exports = router;
