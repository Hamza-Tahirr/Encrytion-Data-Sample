/**
 * login.js
 * ---------------------------------------------------------------------------
 * Two jobs, both small:
 *   1. Turn an ?error= code in the URL into a human message.
 *   2. Ask the server whether sign-in is actually usable, and say so if not.
 *
 * ===========================================================================
 *  THE IMPORTANT PART: WE NEVER RENDER TEXT FROM THE URL
 * ===========================================================================
 * The obvious way to show a login error is for the server to redirect to
 *
 *     /login?message=Something%20went%20wrong
 *
 * and for this file to display that message. Do not do that. It is textbook
 * **reflected XSS**: the URL is attacker-controlled, so anyone can send a victim
 * a crafted link and have arbitrary content - or, with innerHTML, arbitrary
 * script - rendered inside your login page. Phishing a password field onto a real
 * login URL is exactly how this gets abused.
 *
 * So the server only ever sends a short CODE from a fixed set, and the message
 * text lives HERE, in code the attacker cannot influence. An unrecognised code
 * falls back to a generic message rather than being displayed.
 *
 * Belt and braces, the code is also rendered with textContent, never innerHTML.
 */

'use strict';

(function () {
  const alertEl = document.getElementById('alert');
  const hintEl = document.getElementById('hint');
  const buttonEl = document.getElementById('signin-btn');

  /**
   * The complete set of messages. Anything not in this map is not displayable -
   * which is the point.
   */
  const MESSAGES = {
    denied: {
      kind: 'error',
      text:
        'That Google account is not authorised to use this application. ' +
        'If you believe it should be, ask the administrator to add it.',
    },
    failed: {
      kind: 'error',
      text: 'Sign-in could not be completed. Please try again.',
    },
    cancelled: {
      kind: 'warn',
      text: 'Sign-in was cancelled. Choose an account to continue.',
    },
    expired: {
      kind: 'warn',
      text: 'Your session has expired. Please sign in again.',
    },
    signedout: {
      kind: 'warn',
      text: 'You have been signed out.',
    },
  };

  /** Show a message. textContent, never innerHTML. */
  function showAlert(kind, text) {
    alertEl.textContent = text;
    alertEl.className = `alert is-${kind}`;
  }

  /* --- 1. the ?error= code ------------------------------------------------
   *
   * URLSearchParams handles the decoding safely. We look the code up in the map
   * above rather than trusting it; note the `Object.hasOwn` guard, without which
   * ?error=constructor or ?error=__proto__ would find something unintended on
   * the prototype chain. */
  const params = new URLSearchParams(window.location.search);
  const code = params.get('error');

  if (code) {
    const entry = Object.hasOwn(MESSAGES, code) ? MESSAGES[code] : null;
    if (entry) {
      showAlert(entry.kind, entry.text);
    } else {
      showAlert('error', 'Sign-in could not be completed. Please try again.');
    }

    /* Strip the query string from the address bar.
     *
     * Otherwise the error sticks around: refresh the page and it reappears, and
     * if the user copies the URL to share it, the error travels with it.
     * replaceState rewrites the visible URL without another navigation. */
    window.history.replaceState({}, '', '/login');
  }

  /* --- 2. is sign-in actually available? ---------------------------------
   *
   * Without this, clicking the button when Google is not configured produces a
   * raw JSON 503 in the browser - technically correct, completely unhelpful. One
   * request up front lets us explain the problem before the user hits it. */
  fetch('/auth/status')
    .then((response) => (response.ok ? response.json() : null))
    .then((status) => {
      if (!status) return;

      if (!status.googleConfigured) {
        showAlert(
          'warn',
          'Google Sign-In is not configured on this server yet. ' +
            'Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to .env — ' +
            'see SETUP-GOOGLE-LOGIN.md.'
        );
        buttonEl.classList.add('is-disabled');
        buttonEl.setAttribute('aria-disabled', 'true');
        // Remove href as well as adding the class. pointer-events:none stops a
        // mouse, but a keyboard user can still activate a focused link.
        buttonEl.removeAttribute('href');
        hintEl.textContent = 'Setup required before anyone can sign in.';
        return;
      }

      if (status.authorizedAccountCount === 0) {
        /* Fail closed, and say so. An empty allowlist means NOBODY may sign in -
         * it must never be read as "no restrictions". */
        showAlert(
          'warn',
          'No accounts are authorised on this server, so nobody can sign in. ' +
            'Run:  npm run authorize -- your@email.com'
        );
        buttonEl.classList.add('is-disabled');
        buttonEl.setAttribute('aria-disabled', 'true');
        buttonEl.removeAttribute('href');
        return;
      }

      /* Deliberately does NOT say which accounts are authorised, or how the
       * addresses are stored. `authorizedAccountCount` is a number and nothing
       * more - enough to detect a broken setup, useless for finding a target. */
      hintEl.textContent =
        status.authorizedAccountCount === 1
          ? 'One account is authorised. Others will be refused.'
          : `${status.authorizedAccountCount} accounts are authorised. Others will be refused.`;
    })
    .catch(() => {
      /* The status check is a convenience, not a gate. If it fails - server
       * restarting, network blip - leave the button enabled and let the real
       * flow report any problem. Disabling sign-in because a diagnostic endpoint
       * was unreachable would be worse than the problem it detects. */
    });
})();
