/**
 * login.js
 * ---------------------------------------------------------------------------
 * Drives the two-step sign-in: email, then the six-digit code.
 *
 * ===========================================================================
 *  WE NEVER RENDER TEXT THAT CAME FROM A URL
 * ===========================================================================
 * The obvious way to show a login error is for the server to redirect to
 *
 *     /login?message=Something%20went%20wrong
 *
 * and for this file to display that message. Do not. It is textbook **reflected
 * XSS**: the URL is attacker-controlled, so anyone can send a victim a crafted
 * link and have arbitrary content rendered inside your login page - with
 * innerHTML, arbitrary script. Phishing a fake password field onto a real login
 * URL is exactly how this gets abused.
 *
 * So the server only ever sends a short CODE from a fixed set, and the message
 * text lives HERE, in code an attacker cannot influence. An unrecognised code
 * falls back to a generic message rather than being displayed.
 *
 * Error text that comes from the API (rather than the URL) IS displayed, because
 * it is written by our own server - but always with textContent, never innerHTML.
 */

'use strict';

(function () {
  const el = {
    alert: document.getElementById('alert'),
    stepEmail: document.getElementById('step-email'),
    stepCode: document.getElementById('step-code'),

    emailForm: document.getElementById('email-form'),
    email: document.getElementById('email'),
    emailError: document.getElementById('email-error'),
    sendBtn: document.getElementById('send-btn'),

    codeForm: document.getElementById('code-form'),
    code: document.getElementById('code'),
    codeError: document.getElementById('code-error'),
    verifyBtn: document.getElementById('verify-btn'),

    sentTo: document.getElementById('sent-to'),
    ttlMinutes: document.getElementById('ttl-minutes'),
    devNotice: document.getElementById('dev-notice'),
    resendBtn: document.getElementById('resend-btn'),
    changeEmailBtn: document.getElementById('change-email-btn'),
    accountCount: document.getElementById('account-count'),
  };

  /** Messages for ?error= codes. Anything not in here is not displayable. */
  const URL_MESSAGES = {
    expired: { kind: 'warn', text: 'Your session has expired. Please sign in again.' },
    signedout: { kind: 'warn', text: 'You have been signed out.' },
  };

  let resendTimer = null;

  /* --- small helpers ---------------------------------------------------- */

  function showAlert(kind, text) {
    el.alert.textContent = text; // textContent, never innerHTML
    el.alert.className = `alert is-${kind}`;
  }

  function clearAlert() {
    el.alert.textContent = '';
    el.alert.className = 'alert';
  }

  function setFieldError(node, input, message) {
    node.textContent = message || '';
    if (input) {
      input.classList.toggle('is-invalid', Boolean(message));
      if (message) input.setAttribute('aria-invalid', 'true');
      else input.removeAttribute('aria-invalid');
    }
  }

  function setLoading(button, loading) {
    button.disabled = loading;
    button.classList.toggle('is-loading', loading);
  }

  /**
   * POST JSON and return { status, body }.
   *
   * Reads the body as text first, then parses. response.json() throws if the body
   * is not JSON and hides what the server actually sent - so an HTML error page
   * from a proxy would surface as "Unexpected token <" instead of something
   * useful.
   */
  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {}),
    });
    const raw = await response.text();
    let body = null;
    if (raw) {
      try {
        body = JSON.parse(raw);
      } catch {
        body = null;
      }
    }
    return { status: response.status, body };
  }

  /* --- step switching --------------------------------------------------- */

  function showCodeStep(email, resendAfterSeconds) {
    el.stepEmail.hidden = true;
    el.stepCode.hidden = false;
    el.sentTo.textContent = email; // textContent - the user typed this
    el.code.value = '';
    setFieldError(el.codeError, el.code, '');
    el.code.focus();
    startResendCooldown(resendAfterSeconds);
  }

  function showEmailStep() {
    el.stepCode.hidden = true;
    el.stepEmail.hidden = false;
    stopResendCooldown();
    el.email.focus();
  }

  /**
   * Disable "Resend code" and count down.
   *
   * The server enforces the cooldown regardless - this is only so the button does
   * not look broken when it refuses. Client-side timers are a courtesy; never a
   * control.
   */
  function startResendCooldown(seconds) {
    stopResendCooldown();
    let remaining = Number(seconds) || 0;

    const tick = () => {
      if (remaining <= 0) {
        el.resendBtn.disabled = false;
        el.resendBtn.textContent = 'Resend code';
        stopResendCooldown();
        return;
      }
      el.resendBtn.disabled = true;
      el.resendBtn.textContent = `Resend code (${remaining}s)`;
      remaining -= 1;
    };

    tick();
    if (remaining > 0) resendTimer = setInterval(tick, 1000);
  }

  function stopResendCooldown() {
    if (resendTimer) {
      clearInterval(resendTimer);
      resendTimer = null;
    }
  }

  /* --- step 1: request a code ------------------------------------------ */

  async function requestCode(email, { isResend } = {}) {
    const button = isResend ? el.resendBtn : el.sendBtn;
    setLoading(button, true);
    clearAlert();
    setFieldError(el.emailError, el.email, '');

    try {
      const { status, body } = await postJson('/auth/request-code', { email });

      if (status === 429) {
        // Either the per-address cooldown or the per-IP rate limit.
        showAlert('warn', (body && body.error) || 'Please wait before requesting another code.');
        if (body && body.cooldownSeconds) startResendCooldown(body.cooldownSeconds);
        return;
      }

      if (status === 422) {
        setFieldError(el.emailError, el.email, (body && body.error) || 'Enter a valid email address.');
        return;
      }

      if (status === 503) {
        // Server misconfiguration - nobody is authorised at all.
        showAlert('warn', (body && body.error) || 'Sign-in is not available on this server.');
        return;
      }

      if (status !== 200 || !body || !body.ok) {
        showAlert('error', (body && body.error) || `Could not send a code (HTTP ${status}).`);
        return;
      }

      /* The message deliberately says "IF that address is authorised". The server
       * responds identically whether or not it is, so the login page cannot be
       * used to discover which addresses are allowed in. Repeating that wording
       * here keeps the promise honest - we are not claiming an email was sent. */
      showAlert('ok', body.message);

      if (body.codeInServerConsole) el.devNotice.hidden = false;
      if (body.expiresInSeconds) {
        el.ttlMinutes.textContent = String(Math.round(body.expiresInSeconds / 60));
      }

      showCodeStep(email, body.resendAfterSeconds);
    } catch {
      /* fetch() rejects only on a NETWORK failure - no connection, DNS, blocked
       * request, server down. An HTTP 500 does NOT reject; it resolves with
       * ok:false, handled above. Mixing these two up is a very common source of
       * "why is my error handling not firing?". */
      showAlert('error', 'Could not reach the server. Check that it is running and try again.');
    } finally {
      setLoading(button, false);
    }
  }

  el.emailForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const email = el.email.value.trim();
    if (email === '') {
      setFieldError(el.emailError, el.email, 'Enter your email address.');
      el.email.focus();
      return;
    }
    // A deliberately loose shape check. The server validates properly; this only
    // catches an obvious typo before a round trip.
    if (!/^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/.test(email)) {
      setFieldError(el.emailError, el.email, 'That does not look like a valid email address.');
      el.email.focus();
      return;
    }
    requestCode(email, { isResend: false });
  });

  el.resendBtn.addEventListener('click', () => {
    const email = el.sentTo.textContent.trim();
    if (email) requestCode(email, { isResend: true });
  });

  el.changeEmailBtn.addEventListener('click', async () => {
    /* Tell the server to destroy the pending code, not just forget it here.
     * Otherwise the address stays in cooldown for no reason and an already-emailed
     * code remains valid after the user visibly abandoned it. */
    try {
      await postJson('/auth/cancel', {});
    } catch {
      /* Even if that fails, let them go back - the code expires on its own. */
    }
    clearAlert();
    el.email.value = '';
    showEmailStep();
  });

  /* --- step 2: verify the code ----------------------------------------- */

  el.codeForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const code = el.code.value.trim();
    setFieldError(el.codeError, el.code, '');

    if (!/^\d{6}$/.test(code)) {
      setFieldError(el.codeError, el.code, 'Enter the six digits from your email.');
      el.code.focus();
      return;
    }

    setLoading(el.verifyBtn, true);
    clearAlert();

    try {
      const { status, body } = await postJson('/auth/verify-code', { code });

      if (status === 200 && body && body.ok) {
        // Straight in. A full navigation, so the session cookie is definitely
        // applied before the next page loads.
        window.location.href = body.redirect || '/';
        return;
      }

      /* `restart: true` means the challenge is gone - expired, locked out, or
       * never existed. Sending them back to step 1 is the only useful move;
       * leaving them staring at a code field that can no longer work is not. */
      if (body && body.restart) {
        showAlert('error', body.error || 'That code is no longer valid. Request a new one.');
        el.code.value = '';
        showEmailStep();
        return;
      }

      let message = (body && body.error) || 'That code is not correct.';
      if (body && typeof body.attemptsLeft === 'number') {
        message +=
          body.attemptsLeft === 1
            ? ' One attempt left.'
            : ` ${body.attemptsLeft} attempts left.`;
      }
      setFieldError(el.codeError, el.code, message);
      el.code.select();
    } catch {
      showAlert('error', 'Could not reach the server. Check that it is running and try again.');
    } finally {
      setLoading(el.verifyBtn, false);
    }
  });

  /* Digits only, and submit as soon as six are entered.
   *
   * The auto-submit is worth it: pasting a code from an email is the common case,
   * and making the user then reach for a button is a pointless extra step. */
  el.code.addEventListener('input', () => {
    const cleaned = el.code.value.replace(/\D/g, '').slice(0, 6);
    if (cleaned !== el.code.value) el.code.value = cleaned;
    if (el.code.classList.contains('is-invalid')) setFieldError(el.codeError, el.code, '');
    if (cleaned.length === 6) {
      el.codeForm.requestSubmit();
    }
  });

  /* --- on load --------------------------------------------------------- */

  // 1. A message carried in the URL, from a fixed map. See the note at the top.
  const params = new URLSearchParams(window.location.search);
  const urlCode = params.get('error');
  if (urlCode) {
    const entry = Object.hasOwn(URL_MESSAGES, urlCode) ? URL_MESSAGES[urlCode] : null;
    showAlert(entry ? entry.kind : 'error', entry ? entry.text : 'Please sign in again.');
    /* Strip the query string. Otherwise the message reappears on every refresh,
     * and travels with the URL if the user copies it to share. */
    window.history.replaceState({}, '', '/login');
  }

  // 2. Setup state, so a broken configuration is visible before anyone tries.
  fetch('/auth/status')
    .then((r) => (r.ok ? r.json() : null))
    .then((status) => {
      if (!status) return;

      if (status.codeTtlMinutes) el.ttlMinutes.textContent = String(status.codeTtlMinutes);
      if (status.codeInServerConsole) el.devNotice.hidden = false;

      if (status.authorizedAccountCount === 0) {
        /* Fail closed, and say so. An empty allowlist means NOBODY may sign in -
         * it must never be read as "no restrictions". */
        showAlert(
          'warn',
          'No accounts are authorised on this server, so nobody can sign in. ' +
            'Run locally: npm run vault:authorize'
        );
        el.sendBtn.disabled = true;
        return;
      }

      /* Deliberately a COUNT and nothing more. Naming the authorised addresses
       * here would hand over exactly what the hashed allowlist exists to hide. */
      el.accountCount.textContent =
        status.authorizedAccountCount === 1
          ? 'One address is authorised. Others will be refused.'
          : `${status.authorizedAccountCount} addresses are authorised. Others will be refused.`;
    })
    .catch(() => {
      /* A convenience, not a gate. If the status check fails - server restarting,
       * network blip - leave the form usable and let the real request report any
       * problem. Disabling sign-in because a diagnostic endpoint was unreachable
       * would be worse than the problem it detects. */
    });

  // 3. Mid-login already? Restore step 2 instead of dumping them back to step 1
  //    with a code sitting unused in their inbox.
  fetch('/auth/pending')
    .then((r) => (r.ok ? r.json() : null))
    .then((state) => {
      if (state && state.pending && state.email) {
        showCodeStep(state.email, state.resendAfterSeconds);
      } else {
        el.email.focus();
      }
    })
    .catch(() => {
      el.email.focus();
    });

  /* ---------------------------------------------------------------------
   *  "Why am I suddenly back here?"
   *
   * public/js/idle-timeout.js sends the browser to /login?timeout=1 once the
   * inactivity window lapses. Without a word of explanation that looks like the
   * application logged the user out at random, or worse like it lost their work
   * for no reason - and the natural next step is to assume something is broken
   * and report a bug.
   *
   * Read from location.search rather than from any server response: the flag is
   * pure UI, it carries no authority, and treating it as a hint rather than as
   * state means a hand-typed ?timeout=1 does nothing more than show a sentence.
   * ------------------------------------------------------------------ */
  try {
    if (new URLSearchParams(window.location.search).get('timeout') === '1') {
      el.emailError.textContent =
        'You were signed out because of inactivity. Please sign in again.';
    }
  } catch {
    /* URLSearchParams is everywhere this app runs, but a missing notice must never
     * be the thing that stops the login page working. */
  }
})();
