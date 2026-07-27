/**
 * auth.js
 * ---------------------------------------------------------------------------
 * Google Sign-In, restricted to an allowlist whose contents are not readable
 * anywhere in the code or configuration.
 *
 * ===========================================================================
 *  WHICH OAUTH FLOW, AND WHY
 * ===========================================================================
 * We use the **Authorization Code flow** (server-side), not the Google Identity
 * Services JavaScript button.
 *
 * The GIS button is easier to bolt on, but it requires loading a script from
 * accounts.google.com into our page - which means punching a hole in the
 * Content-Security-Policy that protects the whole application from XSS. Trading
 * a real defence for a bit of convenience is the wrong way round.
 *
 * The code flow is pure server-side redirects. No third-party script runs on our
 * origin, the CSP stays strict, and the client secret never reaches the browser.
 *
 * THE FLOW:
 *   1. User clicks Sign in    -> GET  /auth/google
 *   2. We redirect to Google with state + nonce + PKCE challenge
 *   3. User picks their Google account
 *   4. Google redirects back   -> GET  /auth/google/callback?code=...&state=...
 *   5. We verify `state`, then exchange the code for tokens SERVER-TO-SERVER
 *   6. We verify the ID token's signature, issuer, audience, expiry and nonce
 *   7. We check the email against the hashed allowlist
 *   8. Allowed -> set a signed session cookie. Denied -> 403, and log it.
 *
 * ===========================================================================
 *  THE THREE PARAMETERS PEOPLE SKIP, AND WHAT EACH ONE STOPS
 * ===========================================================================
 *   state  - a random value we generate, stash in a cookie, and require to come
 *            back unchanged. Stops **CSRF on the login flow**: without it an
 *            attacker could send you a crafted callback URL containing THEIR
 *            authorization code, and you would silently end up logged in as them.
 *
 *   nonce  - a random value we put in the request and require inside the returned
 *            ID token. Stops **token replay**: an ID token captured from an
 *            earlier session cannot be re-submitted, because its nonce will not
 *            match the one we are currently expecting.
 *
 *   PKCE   - we send a hash of a secret, then prove we know the secret when
 *            exchanging the code. Stops **authorization code interception**: an
 *            attacker who steals the code from a URL, a log or browser history
 *            still cannot exchange it.
 *
 * All three are cheap. Omitting them is how OAuth implementations get broken.
 */

'use strict';

const crypto = require('node:crypto');
const config = require('./config');
const cryptoModule = require('./crypto');

const keys = config.encryption.keys;

/* ===========================================================================
 * GOOGLE ENDPOINTS
 *
 * Hard-coded rather than fetched from the OpenID discovery document
 * (https://accounts.google.com/.well-known/openid-configuration).
 *
 * The discovery document is the more "correct" approach, but it makes startup
 * depend on a network call to Google, and these three URLs have been stable for
 * over a decade. The JWKS, by contrast, we DO fetch, because Google genuinely
 * rotates its signing keys every few weeks - hard-coding those would break the
 * login without warning.
 * ======================================================================== */
const GOOGLE = Object.freeze({
  authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenUrl: 'https://oauth2.googleapis.com/token',
  jwksUrl: 'https://www.googleapis.com/oauth2/v3/certs',
  // The `iss` claim Google puts in its ID tokens. It uses both forms
  // historically, so both are accepted - checking for only one is a real cause
  // of intermittent login failures.
  issuers: ['https://accounts.google.com', 'accounts.google.com'],
});

/* ===========================================================================
 * COOKIES
 * ======================================================================== */

const SESSION_COOKIE = 'cvc_session';
const OAUTH_COOKIE = 'cvc_oauth';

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
 *   SameSite=Lax - the browser will not attach this cookie to cross-site fetch,
 *               XHR, POST or DELETE requests. That gives us CSRF protection for
 *               free on every state-changing admin action.
 *
 *               Why Lax and not Strict? Because the OAuth callback is a
 *               cross-site top-level navigation - Google redirects the browser
 *               to us. Strict would refuse to send the cookie on that
 *               navigation and the login would fail with no useful error. Lax
 *               permits top-level GET navigations while still blocking the
 *               request types CSRF actually uses. It also keeps CV download
 *               links working, since those are ordinary <a href> navigations.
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
    'SameSite=Lax',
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
  const parts = [`${name}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (config.isProduction) parts.push('Secure');
  const existing = res.getHeader('Set-Cookie');
  const cookie = parts.join('; ');
  res.setHeader('Set-Cookie', existing ? [].concat(existing, cookie) : cookie);
}

/* ===========================================================================
 * JWKS - Google's public signing keys
 * ======================================================================== */

let jwksCache = { keys: [], fetchedAt: 0, maxAgeMs: 0 };

/**
 * Fetch and cache Google's JSON Web Key Set.
 *
 * Cached because Google rate-limits it and it is requested on every login. The
 * cache duration comes from the response's own Cache-Control header rather than
 * a number we invent, so we automatically respect whatever Google considers
 * current.
 *
 * `forceRefresh` exists for one specific case: an ID token arrives whose `kid`
 * is not in our cache. That means Google rotated its keys since we last looked,
 * and the correct response is to refetch once rather than reject a perfectly
 * valid login.
 */
async function getGoogleKeys(forceRefresh = false) {
  const age = Date.now() - jwksCache.fetchedAt;
  if (!forceRefresh && jwksCache.keys.length > 0 && age < jwksCache.maxAgeMs) {
    return jwksCache.keys;
  }

  const response = await fetch(config.google.jwksUrlOverride || GOOGLE.jwksUrl, {
    // Without a timeout a hung request would hang the login indefinitely.
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`Could not fetch Google signing keys (HTTP ${response.status}).`);
  }
  const body = await response.json();
  if (!Array.isArray(body.keys) || body.keys.length === 0) {
    throw new Error('Google returned an empty key set.');
  }

  // Honour Google's own cache directive; fall back to an hour.
  const cacheControl = response.headers.get('cache-control') || '';
  const maxAgeMatch = /max-age=(\d+)/.exec(cacheControl);
  const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3_600_000;

  jwksCache = { keys: body.keys, fetchedAt: Date.now(), maxAgeMs };
  return jwksCache.keys;
}

/**
 * Verify a Google ID token and return its claims.
 *
 * This is the security-critical function in the file. Every check below closes a
 * specific, documented attack. Removing any one of them is how real
 * authentication bypasses happen.
 */
async function verifyGoogleIdToken(idToken, expectedNonce) {
  if (typeof idToken !== 'string') throw new Error('No ID token received.');

  const segments = idToken.split('.');
  if (segments.length !== 3) throw new Error('ID token is malformed.');

  const [headerB64, payloadB64, signatureB64] = segments;

  let header;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
  } catch {
    throw new Error('ID token header is not valid JSON.');
  }

  /* CHECK 1: the algorithm must be RS256, and we decide that - not the token.
   *
   * This is the single most important line here. A long list of real CVEs came
   * from libraries that trusted the token's own `alg` field:
   *   * `alg: none`  -> signature skipped entirely, forge anything
   *   * RS256 -> HS256 confusion -> sign with the PUBLIC key, which is public
   * We pin the algorithm and refuse anything else. */
  if (header.alg !== 'RS256') {
    throw new Error(`ID token algorithm is "${header.alg}"; only RS256 is accepted.`);
  }
  if (!header.kid) throw new Error('ID token has no key id (kid).');

  /* CHECK 2: signature, against Google's published key for this kid. */
  let googleKeys = await getGoogleKeys();
  let jwk = googleKeys.find((k) => k.kid === header.kid);
  if (!jwk) {
    // Unknown kid - Google probably rotated. Refetch once before giving up.
    googleKeys = await getGoogleKeys(true);
    jwk = googleKeys.find((k) => k.kid === header.kid);
  }
  if (!jwk) throw new Error(`No Google signing key matches kid "${header.kid}".`);

  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const signedData = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
  const signature = Buffer.from(signatureB64, 'base64url');

  if (!crypto.verify('RSA-SHA256', signedData, publicKey, signature)) {
    throw new Error('ID token signature is invalid.');
  }

  // Only NOW is it safe to look at the contents.
  let claims;
  try {
    claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    throw new Error('ID token payload is not valid JSON.');
  }

  /* CHECK 3: issuer. Confirms Google minted this, not some other identity
   * provider whose token happens to be well-formed. */
  if (!GOOGLE.issuers.includes(claims.iss)) {
    throw new Error(`ID token issuer "${claims.iss}" is not Google.`);
  }

  /* CHECK 4: audience must be OUR client id.
   *
   * Without this, a token issued for a completely different Google app would be
   * accepted here. Anyone could point their own app's login at our callback and
   * walk in. This check is what makes the token specific to us. */
  if (claims.aud !== config.google.clientId) {
    throw new Error('ID token was issued for a different application.');
  }

  /* CHECK 5: expiry, with a small allowance for clock skew between machines. */
  const nowSeconds = Math.floor(Date.now() / 1000);
  const SKEW = 60;
  if (typeof claims.exp !== 'number' || claims.exp + SKEW < nowSeconds) {
    throw new Error('ID token has expired.');
  }
  if (typeof claims.iat === 'number' && claims.iat - SKEW > nowSeconds) {
    throw new Error('ID token was issued in the future - check the system clock.');
  }

  /* CHECK 6: nonce. Ties this token to the login attempt we started, so an old
   * token cannot be replayed. */
  if (expectedNonce) {
    if (!claims.nonce) throw new Error('ID token is missing the nonce.');
    if (
      claims.nonce.length !== expectedNonce.length ||
      !crypto.timingSafeEqual(Buffer.from(claims.nonce), Buffer.from(expectedNonce))
    ) {
      throw new Error('ID token nonce does not match this login attempt.');
    }
  }

  /* CHECK 7: the email must be present AND verified by Google.
   *
   * `email_verified: false` means Google has not confirmed the person controls
   * that address. Accepting it would let someone create an account claiming any
   * email they liked - including the one on our allowlist. This check is what
   * makes the allowlist meaningful. */
  if (!claims.email) throw new Error('ID token contains no email address.');
  if (claims.email_verified !== true) {
    throw new Error('Google has not verified this email address.');
  }

  return claims;
}

/* ===========================================================================
 * THE OAUTH REQUEST
 * ======================================================================== */

/**
 * Build the Google consent URL and the short-lived cookie that remembers what we
 * sent, so the callback can verify it.
 */
function beginGoogleLogin(res) {
  const state = cryptoModule.randomToken(32);
  const nonce = cryptoModule.randomToken(32);

  /* PKCE: send SHA-256(verifier) now, prove we know `verifier` at exchange time.
   * S256, never `plain` - `plain` sends the secret itself and protects nothing. */
  const codeVerifier = cryptoModule.randomToken(48);
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');

  /* The three secrets ride in a SIGNED cookie rather than server memory, so the
   * flow survives a restart and would work across multiple processes. Signed, so
   * the browser cannot alter them - an attacker who could rewrite `state` here
   * would defeat the whole point of having it. Two minutes is plenty for a human
   * to pick an account, and keeps the window for any mischief small. */
  const pending = cryptoModule.signSession(
    keys,
    { state, nonce, codeVerifier, purpose: 'oauth-pending' },
    120,
    config.session.epoch
  );
  setCookie(res, OAUTH_COOKIE, pending, 120);

  const params = new URLSearchParams({
    client_id: config.google.clientId,
    redirect_uri: config.google.redirectUri,
    response_type: 'code',
    // Only what we actually need. Asking for more than that is both a privacy
    // problem and something users notice and refuse on the consent screen.
    scope: 'openid email profile',
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    // Always show the account chooser. Without this, Google silently reuses
    // whichever account the browser last used, which is confusing when the
    // whole point is that only one specific account works.
    prompt: 'select_account',
  });

  return `${GOOGLE.authorizeUrl}?${params.toString()}`;
}

/**
 * Exchange the authorization code for tokens.
 *
 * Server-to-server, over TLS, carrying the client secret. This is why the code
 * flow keeps the secret out of the browser entirely.
 */
async function exchangeCodeForTokens(code, codeVerifier) {
  const body = new URLSearchParams({
    code,
    client_id: config.google.clientId,
    client_secret: config.google.clientSecret,
    redirect_uri: config.google.redirectUri,
    grant_type: 'authorization_code',
    code_verifier: codeVerifier,
  });

  const response = await fetch(config.google.tokenUrlOverride || GOOGLE.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
    signal: AbortSignal.timeout(10_000),
  });

  const text = await response.text();
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error(`Google's token endpoint returned a non-JSON response (HTTP ${response.status}).`);
  }

  if (!response.ok) {
    /* Google's error descriptions are genuinely useful for diagnosis
     * (redirect_uri_mismatch, invalid_client) so we surface them in the SERVER
     * log. They must not reach the browser - see the route handler. */
    throw new Error(
      `Token exchange failed: ${payload.error || response.status}` +
        (payload.error_description ? ` - ${payload.error_description}` : '')
    );
  }

  return payload;
}

/**
 * Complete the login. Returns the claims of the authorised user, or throws.
 */
async function completeGoogleLogin(req, res, { code, state }) {
  const cookies = parseCookies(req);
  const pendingToken = cookies[OAUTH_COOKIE];

  // Whatever happens next, this one-shot cookie is finished with. Clearing it
  // immediately means a code cannot be replayed against the same pending state.
  clearCookie(res, OAUTH_COOKIE);

  if (!pendingToken) {
    throw new Error(
      'No pending login found. The attempt may have expired (2 minutes) or ' +
        'cookies may be blocked. Start again from the login page.'
    );
  }

  const pending = cryptoModule.verifySession(keys, pendingToken, config.session.epoch);
  if (!pending || pending.purpose !== 'oauth-pending') {
    throw new Error('The pending login cookie is invalid or has expired.');
  }

  if (typeof state !== 'string' || state.length === 0) {
    throw new Error('Google did not return a state parameter.');
  }
  // Constant-time, for the same reason as everywhere else.
  if (
    state.length !== pending.state.length ||
    !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(pending.state))
  ) {
    throw new Error('State mismatch - possible CSRF attempt on the login flow.');
  }

  if (typeof code !== 'string' || code.length === 0) {
    throw new Error('Google did not return an authorization code.');
  }

  const tokens = await exchangeCodeForTokens(code, pending.codeVerifier);
  const claims = await verifyGoogleIdToken(tokens.id_token, pending.nonce);

  /* THE ALLOWLIST CHECK.
   *
   * Everything above proves WHO this is. This decides whether they may come in.
   * The comparison is against hashes - see crypto.js allowlistHash for why the
   * email itself is nowhere in the code or config. */
  const allowed = cryptoModule.isAllowlisted(keys, claims.email, config.auth.allowedHashes);

  /* Log every attempt, allowed or denied.
   *
   * The requirement was that nobody should be able to quietly add themselves.
   * Preventing that is impossible - whoever controls .env controls the app. But
   * making it VISIBLE is possible, and this is how: a new address appearing here
   * is a record that someone was let in who was not before. */
  const stamp = new Date().toISOString();
  if (allowed) {
    console.log(`[auth] ${stamp}  LOGIN OK       ${claims.email}  (sub ${claims.sub})`);
  } else {
    console.warn(
      `[auth] ${stamp}  LOGIN DENIED   ${claims.email}  (sub ${claims.sub})  ` +
        `- not on the allowlist`
    );
  }

  if (!allowed) {
    const err = new Error('This Google account is not authorised to use this application.');
    err.code = 'NOT_ALLOWLISTED';
    err.email = claims.email;
    throw err;
  }

  /* Issue the session. Note what is NOT stored in it: no tokens from Google, no
   * refresh token, no profile beyond what the page displays. We needed Google
   * only to establish identity once; keeping its credentials afterwards would be
   * extra secret material with no purpose. */
  const sessionToken = cryptoModule.signSession(
    keys,
    {
      email: claims.email,
      name: claims.name || claims.email,
      sub: claims.sub,
      purpose: 'admin-session',
    },
    config.session.ttlSeconds,
    config.session.epoch
  );
  setCookie(res, SESSION_COOKIE, sessionToken, config.session.ttlSeconds);

  return claims;
}

/* ===========================================================================
 * MIDDLEWARE
 * ======================================================================== */

/** Read the session from the request, or null. */
function getSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const claims = cryptoModule.verifySession(keys, token, config.session.epoch);
  if (!claims || claims.purpose !== 'admin-session') return null;

  /* Re-check the allowlist on EVERY request, not just at login.
   *
   * This matters: it means removing someone from AUTHORIZED_USERS locks them out
   * within one request, instead of leaving their existing session valid until it
   * expires hours later. Revocation you cannot rely on is not revocation. */
  if (!cryptoModule.isAllowlisted(keys, claims.email, config.auth.allowedHashes)) {
    console.warn(
      `[auth] Session rejected for ${claims.email} - no longer on the allowlist.`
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
function requireLogin(req, res, next) {
  const session = getSession(req);
  if (session) {
    req.user = session;
    return next();
  }

  /* Decide whether the caller wants JSON or a page.
   *
   * NOTE `req.originalUrl`, NOT `req.path`. Inside a router mounted at a prefix,
   * `req.path` is only the part AFTER the mount point - so for
   * /api/submissions it is just "/". Checking req.path for an "/api/" prefix
   * therefore never matches, and every API call gets a redirect to the login page
   * instead of a 401. A fetch() then receives HTML where it expected JSON, and
   * the error surfaces somewhere completely unrelated. This was a real bug here.
   *
   * The Accept header settles the rest: a browser navigating to a page sends
   * "text/html", while fetch() defaults to "* / *". So a navigation to "/" gets
   * the redirect, and a POST to /api/submissions gets the 401. */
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
 * SameSite=Lax already blocks cross-site fetch/POST/DELETE from carrying the
 * session cookie, so this is a second, independent layer. It costs nothing and
 * covers the case of a browser that mishandles SameSite, or a future change that
 * loosens the cookie policy without anyone noticing.
 *
 * `Sec-Fetch-Site` is set by the browser and cannot be forged by page
 * JavaScript. When it is absent (an older browser, or a deliberate API client
 * like our test suite) we fall back to checking Origin.
 */
function requireSameOrigin(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }

  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') {
    return res.status(403).json({
      ok: false,
      error: 'Cross-site request refused.',
    });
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
  OAUTH_COOKIE,
  parseCookies,
  setCookie,
  clearCookie,
  beginGoogleLogin,
  completeGoogleLogin,
  verifyGoogleIdToken,
  getGoogleKeys,
  getSession,
  requireLogin,
  requireSameOrigin,
};
