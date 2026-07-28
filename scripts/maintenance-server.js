#!/usr/bin/env node
/**
 * maintenance-server.js
 * ---------------------------------------------------------------------------
 * The page shown when the master key cannot be reconstructed, because one of the
 * two key-share databases is unreachable.
 *
 * ===========================================================================
 *  WHY THIS EXISTS, AND WHY IT IS NOT A "DEGRADED MODE"
 * ===========================================================================
 * The obvious request is: if a key-share store is down, let the operator log in
 * anyway and show an empty list. That cannot be built safely, and the reason is
 * worth writing down here so nobody re-proposes it:
 *
 *   AUTHORIZED_USERS holds HMACs computed under a sub-key of the master key. With
 *   no master key there is no authorization DECISION to make - isAllowlisted()
 *   matches nothing, for the real operator as much as for an attacker. So "log in
 *   anyway" is not a relaxation of the check; it requires DELETING the check
 *   (src/auth.js isAllowlisted call sites). There is no partial version.
 *
 *   That inverts the property the whole two-store split was built for. Today one
 *   store down means NO SERVICE. With a login-anyway mode, one store down would
 *   mean NO SECURITY - and taking a MySQL port offline is enormously easier than
 *   breaking AES-256. An attacker who cannot touch the cryptography would be
 *   handed the same result by a SYN flood plus a restart.
 *
 *   Worse, it would collide with this project's own hard rule that no database
 *   administrator may delete or update the audit log. A keyless process writing
 *   audit rows signed with a throwaway key poisons the hash chain, and the app
 *   then refuses to start forever - because verifyChain() correctly reports
 *   forgery. Repairing that requires an administrator to DELETE audit rows, which
 *   is precisely the operation the design exists to make impossible.
 *
 * So this server does the opposite of a degraded mode. It holds no key, opens no
 * database connection, sets no cookie, and has no login form. It answers every
 * request with 503 and an explanation. It cannot leak anything because it can read
 * nothing, and it cannot be escalated because there is nothing to escalate to.
 *
 * It exists so that "one store is down" LOOKS like something to a person with a
 * browser, instead of a process that exited before it opened a port.
 *
 * ===========================================================================
 *  DEPENDENCIES: DELIBERATELY NONE
 * ===========================================================================
 * Not express, not helmet, not src/config.js, not mysql2. src/config.js builds a
 * key ring at module load and THROWS when the key is absent - requiring it here
 * would make this file fail for exactly the reason it exists to report. Every
 * require below is from node: itself.
 */

'use strict';

const http = require('node:http');

/* The port is passed on the command line rather than read from .env, because
 * reading .env would mean parsing configuration this process has no business
 * touching. The launcher already knows the port. */
const PORT = (() => {
  const i = process.argv.indexOf('--port');
  const n = i === -1 ? NaN : Number(process.argv[i + 1]);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : 3000;
})();

/**
 * Which store failed, for the page text. Free-form, never shown a credential.
 *
 * Only the FIRST LINE is kept. keystore.js deliberately appends several lines of
 * operator guidance to that error - which paths to run, where the logs are - and
 * all of it is already on this page in a more readable form. Pasting the whole
 * thing in produced a wall of monospace that ran past the character cap and cut off
 * mid-sentence, which reads like the page itself is broken.
 */
const REASON = (() => {
  const i = process.argv.indexOf('--reason');
  const raw = i === -1 ? '' : String(process.argv[i + 1] || '');
  const firstLine = raw.split(/\r?\n/)[0].trim();
  /* Escaped before it reaches HTML. It comes from a MySQL error string, which can
   * contain a host and port - never a password - but it is still not ours to trust
   * as markup. */
  return firstLine
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .slice(0, 300);
})();

/* Inline <style> is used here and is NOT a CSP violation, because this server
 * sends its own Content-Security-Policy below and deliberately permits
 * 'unsafe-inline' for styles only. The alternative - serving a stylesheet from
 * public/ - would mean this file needed a static file handler, a MIME map and a
 * path traversal guard, all to render one page that must never fail. A page with
 * no script at all and one inline style block is the smaller risk. */
const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Temporarily unavailable - CV Collector</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:grid; place-items:center;
         font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#faf9f5; color:#1f1e1d; padding:2rem; }
  .card { max-width:34rem; background:#fff; border:1px solid #e3dfd6;
          border-radius:14px; padding:2.25rem 2.5rem; }
  .tag { display:inline-block; font-size:.72rem; letter-spacing:.09em;
         font-weight:700; color:#d97757; margin-bottom:1rem; }
  h1 { font-size:1.5rem; margin:0 0 .85rem; }
  p { margin:0 0 1rem; color:#4a4741; }
  ul { margin:0 0 1rem 1.15rem; padding:0; color:#4a4741; }
  li { margin:.3rem 0; }
  code { font-family:Consolas,ui-monospace,monospace; font-size:.9em;
         background:#f2efe7; padding:.12em .38em; border-radius:4px; }
  .why { border-top:1px solid #e3dfd6; margin-top:1.5rem; padding-top:1.25rem;
         font-size:.9rem; color:#6b665e; }
  @media (prefers-color-scheme: dark) {
    body { background:#1a1917; color:#eeece7; }
    .card { background:#242220; border-color:#3a3733; }
    p, ul { color:#c4c0b8; } code { background:#2f2c29; } .why { color:#9b968d; border-color:#3a3733; }
  }
</style>
</head>
<body>
<main class="card">
  <span class="tag">SERVICE UNAVAILABLE</span>
  <h1>The encryption key store is unreachable</h1>
  <p>No data can be shown, and nobody can sign in. This is deliberate, not a
     failure to load &mdash; the application is refusing to operate rather than
     operate without its key.</p>
  <p>The AES-256 master key is split across two independent databases and is
     rebuilt only in memory at startup. Both must be reachable:</p>
  <ul>
    <li>store A &mdash; <code>127.0.0.1:3308</code></li>
    <li>store B &mdash; <code>127.0.0.1:3309</code></li>
  </ul>
  ${REASON ? `<p><code>${REASON}</code></p>` : ''}
  <p>To bring them back up:<br><code>D:\\keyshare-servers\\start-keyshare-servers.cmd</code><br>
     then check with <code>npm run keystore:check</code> and restart.</p>
  <div class="why">
    <strong>Why you cannot simply sign in and see an empty page.</strong>
    The list of who may sign in is stored as HMACs keyed by that same master key,
    so with the key absent there is no way to tell an authorised person from
    anyone else. A mode that let you in regardless would mean taking one database
    offline was enough to disable authentication entirely &mdash; far easier than
    breaking the encryption. So this page holds no key, opens no database
    connection, and has no login form.
  </div>
</main>
</body>
</html>
`;

const server = http.createServer((req, res) => {
  /* Every path, every method, one answer. No routing, so there is no route to
   * find, and no method-specific behaviour to probe. */
  const wantsJson =
    (req.url || '').startsWith('/api/') || !(req.headers.accept || '').includes('text/html');

  /* Retry-After tells a load balancer or uptime monitor this is transient rather
   * than a permanent 4xx, which is the difference between "page it" and "retire
   * the backend". */
  const headers = {
    'Retry-After': '30',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    /* No script anywhere on this page, so script-src is 'none' rather than 'self'.
     * style-src allows inline for the single <style> block - see the note above. */
    'Content-Security-Policy':
      "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  };

  if (wantsJson) {
    res.writeHead(503, { ...headers, 'Content-Type': 'application/json; charset=utf-8' });
    /* Deliberately NOT {ok:true,status:'healthy'}. The real /api/health reports on
     * a SELECT 1 against the application database, which would still succeed while
     * the key store was down - so an uptime check pointed at it would stay green
     * through exactly this outage. Here the answer is unambiguous. */
    res.end(
      JSON.stringify({
        ok: false,
        status: 'key-store-unavailable',
        database: 'not-consulted',
        signin: 'impossible-without-the-master-key',
        detail: REASON || undefined,
      })
    );
    return;
  }

  res.writeHead(503, { ...headers, 'Content-Type': 'text/html; charset=utf-8' });
  res.end(PAGE);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('');
  console.log('  *** MAINTENANCE MODE - the key store is unreachable ***');
  console.log('');
  console.log(`  Serving 503 on http://localhost:${PORT}/  (loopback only)`);
  console.log('  No key is held. No database connection is opened. Nobody can sign in.');
  if (REASON) console.log(`\n  ${REASON.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')}`);
  console.log('');
  console.log('  Bring both stores up, then restart:');
  console.log('    D:\\keyshare-servers\\start-keyshare-servers.cmd');
  console.log('    npm run keystore:check');
  console.log('');
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => server.close(() => process.exit(0)));
}
