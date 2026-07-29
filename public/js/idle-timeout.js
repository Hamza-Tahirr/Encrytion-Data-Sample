/**
 * idle-timeout.js - sign the user out of the PAGE after a period of inactivity.
 * ---------------------------------------------------------------------------
 * REMEMBER WHAT THIS FILE IS FOR. Like form.js, everything here is a
 * CONVENIENCE. It runs on the visitor's computer, where they can edit it, disable
 * it, or skip the browser entirely.
 *
 * The REAL timeout is server-side and cannot be influenced from here: the session
 * cookie carries a short `exp` (SESSION_IDLE_MINUTES) which src/auth.js slides
 * forward on each authenticated request, clamped to an absolute `hardExp` set at
 * login. Once that lapses the server stops accepting the cookie no matter what this
 * file does, and the browser drops it anyway because Max-Age matches.
 *
 * So what is this for? Without it, an abandoned tab keeps SHOWING a filled-in form
 * and an email address until somebody touches it - the screen still says "signed in
 * as ..." long after the session is dead. On a shared or unlocked machine the thing
 * that leaks is what is on the screen, and only the browser can clear that. This
 * file makes the visible state catch up with the real one.
 *
 * It deliberately does NOT ping the server to stay alive. A keepalive would reset
 * the very clock it is counting down, and the timeout would never fire while a tab
 * was open - an idle timeout defeated by its own countdown.
 */

'use strict';

(function () {
  /* Activity means the user is present. Deliberately NOT 'mousemove' on its own -
   * a sleeping laptop with a slightly nudged mouse, or a page under a moving
   * animation, can generate those for hours. These are all events that need a
   * person.
   *
   * 'visibilitychange' is here for the opposite reason: coming BACK to a tab is a
   * moment to re-check whether the session survived, not evidence of activity while
   * it was hidden. It is handled separately below. */
  const ACTIVITY_EVENTS = ['keydown', 'mousedown', 'click', 'wheel', 'touchstart', 'scroll'];

  /* How long before the deadline to warn. Long enough to react, short enough that it
   * is not on screen most of the session. */
  const WARN_BEFORE_SECONDS = 60;

  let idleSeconds = null; // authoritative value, from the server
  let deadline = 0; // ms epoch when we stop showing a signed-in page
  let tick = null;
  let banner = null;

  function ensureBanner() {
    if (banner) return banner;
    banner = document.createElement('div');
    /* A class, never an inline style attribute. The Content-Security-Policy in
     * src/server.js sets style-src 'self' with no 'unsafe-inline', so an inline
     * style would be silently dropped and the banner would render unstyled. The
     * rules live in public/css/style.css. */
    banner.className = 'idle-warning';
    banner.setAttribute('role', 'status');
    banner.setAttribute('aria-live', 'polite');
    document.body.appendChild(banner);
    return banner;
  }

  function clearBanner() {
    if (banner && banner.parentNode) banner.parentNode.removeChild(banner);
    banner = null;
  }

  /**
   * Leave the page.
   *
   * A full navigation, not a re-render. Everything the user typed - name, email,
   * the chosen file - lives in this document, and the only reliable way to be rid
   * of it is to replace the document. `location.replace` rather than `href` so the
   * abandoned page does not sit in the back button waiting to be restored with its
   * fields intact.
   *
   * `?timeout=1` lets the login page explain why the user is suddenly here, instead
   * of leaving them to assume they were logged out at random.
   */
  function signOutOfPage() {
    if (tick) clearInterval(tick);
    clearBanner();
    window.location.replace('/login?timeout=1');
  }

  function resetDeadline() {
    if (idleSeconds === null) return;
    deadline = Date.now() + idleSeconds * 1000;
    clearBanner();
  }

  function onTick() {
    const remaining = Math.round((deadline - Date.now()) / 1000);

    if (remaining <= 0) {
      signOutOfPage();
      return;
    }

    if (remaining <= WARN_BEFORE_SECONDS) {
      const el = ensureBanner();
      el.textContent =
        `You have been inactive. For security you will be signed out in ${remaining} ` +
        `second${remaining === 1 ? '' : 's'}. Press a key or click to stay signed in.`;
    }
  }

  /**
   * Ask the server what the timeout is, rather than hard-coding five minutes.
   *
   * If SESSION_IDLE_MINUTES changes, a hard-coded copy here would drift and the
   * warning would appear at the wrong moment - or worse, the page would keep
   * showing a signed-in view after the server had stopped honouring the cookie.
   * One value, one source.
   *
   * GET /auth/me is a pure read that does NOT slide the session - see the comment on
   * that route - so calling it here cannot extend the very window being measured.
   */
  async function start() {
    let info;
    try {
      const response = await fetch('/auth/me', { credentials: 'same-origin' });
      if (!response.ok) {
        /* Already signed out - the cookie lapsed while the tab was closed, or the
         * allowlist changed. Nothing to count down. */
        signOutOfPage();
        return;
      }
      info = await response.json();
    } catch {
      /* Network failure. Do NOT sign the user out for this: they may simply be
       * offline, and throwing them back to a login page they cannot reach would
       * lose their typed form for no reason. Leave the page alone; the server is
       * still the thing that enforces the timeout. */
      return;
    }

    if (!info || info.signedIn !== true) {
      signOutOfPage();
      return;
    }

    idleSeconds =
      typeof info.idleTimeoutSeconds === 'number' && info.idleTimeoutSeconds > 0
        ? info.idleTimeoutSeconds
        : null;
    if (idleSeconds === null) return; // server did not report one - do nothing

    resetDeadline();
    for (const name of ACTIVITY_EVENTS) {
      /* passive: a scroll listener that cannot preventDefault lets the browser keep
       * scrolling smoothly. capture: so a handler that stops propagation deeper in
       * the page cannot accidentally make the app look idle while it is being used. */
      window.addEventListener(name, resetDeadline, { passive: true, capture: true });
    }

    /* Returning to a hidden tab is the case a timer alone gets wrong: background
     * tabs have their intervals throttled heavily, so the tick may not have fired
     * anywhere near on time. Re-evaluate immediately on becoming visible, comparing
     * wall-clock times rather than trusting how often onTick ran. */
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) onTick();
    });

    tick = setInterval(onTick, 1000);
  }

  start();
})();
