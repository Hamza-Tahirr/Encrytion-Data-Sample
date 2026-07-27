/**
 * form.js - browser-side behaviour for the CV form.
 * ---------------------------------------------------------------------------
 * REMEMBER WHAT THIS FILE IS FOR. Everything here is a CONVENIENCE: instant
 * feedback so the user is not made to wait for a round trip to find out they
 * mistyped their email.
 *
 * None of it is security. This file runs on the visitor's computer, where they
 * can edit it, disable it, or skip the browser entirely. Every rule below is
 * enforced again - properly - by the server in src/validators.js and
 * src/fileSignature.js. If the two ever disagree, the server wins.
 */

'use strict';

// IIFE (immediately-invoked function expression): wraps everything in its own
// scope so none of these names leak onto `window` and collide with anything.
(function () {
  /* --- grab the elements once, up front ------------------------------- */
  const form = document.getElementById('cv-form');
  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('resume');
  const fileNameEl = document.getElementById('file-name');
  const fileSizeEl = document.getElementById('file-size');
  const removeBtn = document.getElementById('remove-file');
  const submitBtn = document.getElementById('submit-btn');
  const resultEl = document.getElementById('result');

  const whoamiEl = document.getElementById('whoami');
  const logoutEl = document.getElementById('logout-btn');

  const fields = {
    firstName: document.getElementById('firstName'),
    lastName: document.getElementById('lastName'),
    email: document.getElementById('email'),
  };

  /* --- session ---------------------------------------------------------
   *
   * This page is only reachable with a valid session, so these two are about
   * confirming and ending it, not establishing it.
   *
   * Note there is no token handling anywhere in this file. The session lives in
   * an httpOnly cookie, which JavaScript deliberately cannot read - that is what
   * stops an XSS bug from stealing it outright. The browser attaches it to
   * same-origin requests by itself.
   */

  fetch('/auth/me')
    .then((response) => (response.ok ? response.json() : null))
    .then((me) => {
      if (!me) return;
      // textContent, never innerHTML - the address comes from a Google profile,
      // which is to say from outside this application.
      whoamiEl.textContent = `Signed in as ${me.email}`;
      whoamiEl.title = `Session expires ${new Date(me.expiresAt).toLocaleString()}`;
    })
    .catch(() => {
      /* Cosmetic only. The form works without the name badge, so a failure here
       * must not block anything. */
    });

  logoutEl.addEventListener('click', async () => {
    try {
      // POST, and same-origin. The server checks Sec-Fetch-Site, and the
      // SameSite=Lax cookie would not be sent cross-site anyway.
      await fetch('/auth/logout', { method: 'POST' });
    } catch {
      /* Leave anyway - the cookie may already be gone, and stranding the user on
       * a page they can no longer use is worse than an optimistic redirect. */
    }
    window.location.href = '/login?error=signedout';
  });

  /* Keep these in step with the server. The server is the authority; these are
   * copies so we can give feedback without a network request. */
  const MAX_BYTES = 5 * 1024 * 1024;
  const ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx'];
  const NAME_PATTERN = /^[\p{L}\p{M}][\p{L}\p{M}'\-. ]*$/u;
  const EMAIL_PATTERN = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

  /* --- small helpers -------------------------------------------------- */

  /** "1536000" -> "1.5 MB" */
  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  /**
   * Show or clear the error message under one field.
   *
   * Note `textContent`, never `innerHTML`.
   *
   * innerHTML PARSES ITS INPUT AS HTML. Some of the strings we display here come
   * from the server, and the server echoes back parts of what the user typed
   * (a filename, for instance). If a filename were
   * `<img src=x onerror=alert(1)>.pdf` and we assigned it with innerHTML, the
   * browser would run that code. That is cross-site scripting (XSS), and it is
   * the single most common bug in web forms.
   *
   * textContent inserts the string as plain text - tags are shown, not executed.
   * The habit to build: reach for textContent by default, and only use innerHTML
   * when you are deliberately rendering HTML you generated yourself.
   */
  function setFieldError(fieldName, message) {
    const errorEl = document.getElementById(`${fieldName}-error`);
    if (errorEl) errorEl.textContent = message || '';

    const input = fields[fieldName];
    if (input) {
      input.classList.toggle('is-invalid', Boolean(message));
      // Tell assistive technology this field is in an error state, not just
      // that it looks red.
      if (message) input.setAttribute('aria-invalid', 'true');
      else input.removeAttribute('aria-invalid');
    }
    if (fieldName === 'resume') {
      dropzone.classList.toggle('is-invalid', Boolean(message));
    }
  }

  function clearAllErrors() {
    ['firstName', 'lastName', 'email', 'resume'].forEach((n) => setFieldError(n, ''));
    resultEl.textContent = '';
    resultEl.className = 'result';
  }

  /** Show the big banner at the bottom. `kind` is success | error | warn. */
  function showResult(message, kind) {
    resultEl.textContent = message;
    resultEl.className = `result is-${kind}`;
    // Bring it into view on a small screen, where it may be below the fold.
    resultEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  /* --- file selection ------------------------------------------------- */

  /**
   * Client-side file checks. Extension and size only.
   *
   * We deliberately do NOT try to check the magic bytes here. We could
   * (FileReader can read the first few bytes) but there is no point: a hostile
   * user simply edits this function out. The server does that check, where it
   * cannot be bypassed. Here we only catch honest mistakes early.
   */
  function checkFileLocally(file) {
    const name = file.name.toLowerCase();
    const hasAllowed = ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext));

    if (!hasAllowed) {
      return `Only ${ALLOWED_EXTENSIONS.join(', ')} files are accepted.`;
    }
    if (file.size === 0) {
      return 'That file is empty (0 bytes).';
    }
    if (file.size > MAX_BYTES) {
      return `That file is ${formatBytes(file.size)}. The limit is ${formatBytes(MAX_BYTES)}.`;
    }
    return null;
  }

  /** Switch the dropzone into its "file chosen" state. */
  function showSelectedFile(file) {
    fileNameEl.textContent = file.name;      // textContent - see note above
    fileSizeEl.textContent = formatBytes(file.size);
    dropzone.dataset.state = 'filled';
  }

  /** Switch the dropzone back to empty and clear the input. */
  function clearSelectedFile() {
    // Setting .value = '' is the reliable way to empty a file input. You cannot
    // assign a filename to it - browsers forbid that for obvious reasons.
    fileInput.value = '';
    dropzone.dataset.state = 'empty';
    fileNameEl.textContent = '';
    fileSizeEl.textContent = '';
  }

  fileInput.addEventListener('change', () => {
    setFieldError('resume', '');
    const file = fileInput.files[0];
    if (!file) return clearSelectedFile();

    const problem = checkFileLocally(file);
    if (problem) {
      setFieldError('resume', problem);
      clearSelectedFile();
      return;
    }
    showSelectedFile(file);
  });

  removeBtn.addEventListener('click', () => {
    clearSelectedFile();
    setFieldError('resume', '');
    fileInput.focus();
  });

  /* --- drag and drop -------------------------------------------------- */

  /*
   * Why preventDefault() on every one of these events?
   *
   * The browser's DEFAULT behaviour for a dropped file is to navigate away and
   * open it, discarding your page and everything typed into it. To take over,
   * you must cancel the default on dragover AND dragenter - cancelling only
   * `drop` is a classic mistake that leaves the page still navigating away.
   */
  ['dragenter', 'dragover'].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.add('is-dragover');
    });
  });

  ['dragleave', 'drop'].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.remove('is-dragover');
    });
  });

  dropzone.addEventListener('drop', (event) => {
    const dropped = event.dataTransfer?.files;
    if (!dropped || dropped.length === 0) return;

    if (dropped.length > 1) {
      setFieldError('resume', 'Please drop one file only.');
      return;
    }

    /*
     * DataTransfer lets us assign the dropped file into the real <input>.
     * Doing it this way (rather than keeping the File in a JS variable) means
     * the input remains the single source of truth, so the normal form-submit
     * path needs no special case for dropped files.
     */
    const transfer = new DataTransfer();
    transfer.items.add(dropped[0]);
    fileInput.files = transfer.files;

    // Fire `change` by hand: assigning .files programmatically does not raise
    // the event, so the handler above would otherwise never run.
    fileInput.dispatchEvent(new Event('change'));
  });

  /* --- live validation ------------------------------------------------ */

  /*
   * Validate on `blur` (when the user leaves the field), not on every keystroke.
   * Telling someone their email is invalid after they have typed "h" is
   * irritating and makes the form feel hostile.
   */
  Object.entries(fields).forEach(([name, input]) => {
    input.addEventListener('blur', () => {
      const value = input.value.trim();
      if (value === '') return; // do not scold for an untouched field

      if (name === 'email') {
        if (!EMAIL_PATTERN.test(value)) {
          setFieldError(name, 'Please enter a valid email address.');
          return;
        }
      } else if (!NAME_PATTERN.test(value)) {
        setFieldError(name, 'Letters, spaces, hyphens and apostrophes only.');
        return;
      }
      setFieldError(name, '');
    });

    // Clear the error as soon as they start fixing it - immediate reassurance.
    input.addEventListener('input', () => {
      if (input.classList.contains('is-invalid')) setFieldError(name, '');
    });
  });

  /** Full pre-flight check. Returns true if the form looks submittable. */
  function validateBeforeSubmit() {
    let firstBad = null;

    const checks = [
      ['firstName', 'First name is required.', 'Letters, spaces, hyphens and apostrophes only.'],
      ['lastName', 'Last name is required.', 'Letters, spaces, hyphens and apostrophes only.'],
    ];

    for (const [name, emptyMsg, badMsg] of checks) {
      const value = fields[name].value.trim();
      if (value === '') {
        setFieldError(name, emptyMsg);
        firstBad = firstBad || fields[name];
      } else if (!NAME_PATTERN.test(value)) {
        setFieldError(name, badMsg);
        firstBad = firstBad || fields[name];
      }
    }

    const email = fields.email.value.trim();
    if (email === '') {
      setFieldError('email', 'Email is required.');
      firstBad = firstBad || fields.email;
    } else if (!EMAIL_PATTERN.test(email)) {
      setFieldError('email', 'Please enter a valid email address.');
      firstBad = firstBad || fields.email;
    }

    const file = fileInput.files[0];
    if (!file) {
      setFieldError('resume', 'Please attach your CV or resume.');
      firstBad = firstBad || fileInput;
    } else {
      const problem = checkFileLocally(file);
      if (problem) {
        setFieldError('resume', problem);
        firstBad = firstBad || fileInput;
      }
    }

    if (firstBad) {
      // Move focus to the first problem so a keyboard user is taken straight
      // there instead of having to hunt for the red text.
      firstBad.focus();
      return false;
    }
    return true;
  }

  /* --- submit --------------------------------------------------------- */

  form.addEventListener('submit', async (event) => {
    // Stop the browser's default submit, which would reload the page.
    event.preventDefault();

    clearAllErrors();
    if (!validateBeforeSubmit()) return;

    // Disable the button while the request is in flight. Without this, an
    // impatient double-click sends two requests and creates two records.
    submitBtn.disabled = true;
    submitBtn.classList.add('is-loading');

    try {
      /*
       * FormData builds a multipart/form-data body - the only encoding that can
       * carry a file.
       *
       * IMPORTANT: do NOT set a Content-Type header yourself here. multipart
       * requires a unique "boundary" string in the header, and the browser
       * generates it for you when you pass a FormData object. Setting
       * 'multipart/form-data' manually omits the boundary and the server cannot
       * parse the body - a genuinely baffling error to debug.
       */
      const body = new FormData();
      body.append('firstName', fields.firstName.value.trim());
      body.append('lastName', fields.lastName.value.trim());
      body.append('email', fields.email.value.trim());
      body.append('resume', fileInput.files[0]);

      const response = await fetch('/api/submissions', { method: 'POST', body });

      /*
       * Read the body as text first, then try to parse it.
       *
       * response.json() throws if the body is not JSON, and it throws in a way
       * that hides what the server actually sent. If something upstream returned
       * an HTML error page or a proxy timeout, this way we can still show
       * something useful instead of "Unexpected token < in JSON".
       */
      const raw = await response.text();
      let payload;
      try {
        payload = JSON.parse(raw);
      } catch {
        showResult(
          `The server returned an unexpected response (HTTP ${response.status}). ` +
            `Please try again.`,
          'error'
        );
        return;
      }

      if (response.status === 401) {
        /* The session expired while this page was open. Nothing the user can do
         * here, so send them to sign in again rather than showing an error over a
         * form that can no longer submit.
         *
         * ?error=expired is a CODE, looked up in a fixed map by login.js. No text
         * from here is ever rendered into that page - see the note in login.js
         * about reflected XSS. */
        window.location.href = '/login?error=expired';
        return;
      }

      if (!response.ok) {
        // Field-specific errors: paint them onto the right inputs.
        if (payload.errors && typeof payload.errors === 'object') {
          Object.entries(payload.errors).forEach(([field, message]) => {
            setFieldError(field, String(message));
          });
          showResult('Please fix the highlighted fields and submit again.', 'error');
        } else {
          showResult(payload.error || `Submission failed (HTTP ${response.status}).`, 'error');
        }
        return;
      }

      /* --- success --- */
      if (payload.duplicate) {
        // Not a failure, but not a new record either - warn colouring is honest.
        showResult(payload.message, 'warn');
      } else {
        showResult(payload.message, 'success');
        // Reset only on a genuine new submission, so the user can see what was
        // sent if it was a duplicate.
        form.reset();
        clearSelectedFile();
      }
    } catch (networkError) {
      /*
       * fetch() only rejects on a NETWORK failure - no connection, DNS failure,
       * request blocked, server not running. An HTTP 500 does NOT reject; it
       * resolves with response.ok === false, which we handled above. Mixing
       * these two up is a very common source of "why is my error handling not
       * firing?".
       */
      console.error('Network error:', networkError);
      showResult(
        'Could not reach the server. Check that it is running and try again.',
        'error'
      );
    } finally {
      // `finally` runs on success, on failure, and on early return - so the
      // button can never get stuck in its disabled/loading state.
      submitBtn.disabled = false;
      submitBtn.classList.remove('is-loading');
    }
  });
})();
