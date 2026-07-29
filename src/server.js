/**
 * server.js
 * ---------------------------------------------------------------------------
 * Wires everything together and starts listening.
 *
 * MIDDLEWARE ORDER MATTERS IN EXPRESS. Requests fall through this file top to
 * bottom, so the sequence below is chosen, not accidental:
 *
 *   1. Security headers      - must be set before anything can send a response
 *   2. Body parsers          - so req.body exists by the time routes run
 *   3. Static public files   - cheap, no DB, serve and stop
 *   4. API routes            - the real work
 *   5. 404 handler           - only reached if nothing above matched
 *   6. Error handler         - Express only calls this for errors; it must be
 *                              registered LAST or it will never fire
 */

'use strict';

const express = require('express');
const helmet = require('helmet');
const path = require('node:path');

const config = require('./config');
const db = require('./db');
const storage = require('./storage');
const submissionsRouter = require('./routes/submissions');
const authRouter = require('./routes/auth');
const auth = require('./auth');
const mailer = require('./mailer');
const audit = require('./audit');

const app = express();

/** Just a dim arrow for the startup banner. Kept out of the template literals
 *  so the escape sequence appears once rather than four times. */
const DIM_ARROW = '\x1b[2m->\x1b[0m';

/* ===========================================================================
 * 1. SECURITY HEADERS
 *
 * helmet sets a batch of HTTP headers that tell the browser to be strict.
 * They cost nothing and remove whole categories of attack.
 * ======================================================================== */
app.use(
  helmet({
    /* Content-Security-Policy: a whitelist of where the page may load code,
     * styles and images from. This is the single strongest defence against
     * cross-site scripting (XSS): even if an attacker managed to get a
     * <script> tag onto our page, the browser would refuse to run it because
     * it does not come from an allowed source.
     *
     * We spell the policy out rather than take the default, because the policy
     * IS the security decision and it should be readable. */
    contentSecurityPolicy: {
      directives: {
        // "By default, only load things from our own origin."
        defaultSrc: ["'self'"],

        // Scripts: our own files only. This is why public/js/*.js are separate
        // files and there is not one line of inline <script> in the HTML - an
        // inline script would be blocked by this directive, and that is exactly
        // the protection we want.
        scriptSrc: ["'self'"],

        // 'none' blocks inline event handlers like onclick="...". All our
        // handlers are attached with addEventListener instead.
        scriptSrcAttr: ["'none'"],

        // Stylesheets from our own origin only.
        styleSrc: ["'self'"],

        // Images: our origin, plus data: URIs for the small inline SVG icons.
        imgSrc: ["'self'", 'data:'],

        fontSrc: ["'self'", 'data:'],

        // Where fetch()/XHR may talk to. Our own API, nowhere else - so
        // injected code cannot quietly ship the CV data off to another server.
        connectSrc: ["'self'"],

        // Forms may only submit back to us, never to an attacker's domain.
        formAction: ["'self'"],

        // No <object>/<embed> at all - legacy plugin territory, pure risk.
        objectSrc: ["'none'"],

        // Nobody may put our pages in an <iframe> on their site. Stops
        // "clickjacking", where an invisible frame tricks users into clicking.
        frameAncestors: ["'self'"],

        // Do not let a <base> tag rewrite where our relative URLs point.
        baseUri: ["'self'"],

        // NOTE: upgrade-insecure-requests is deliberately omitted. It forces
        // http:// to https://, which is right in production but breaks
        // http://localhost during development. Turn it on when you deploy.
        upgradeInsecureRequests: null,
      },
    },

    /* Referrer-Policy: when the user clicks a link away from our site, do not
     * pass the full URL along in a Referer header. Our URLs are not especially
     * sensitive now that the admin surface is gone, but this costs nothing and
     * removes a whole category of accidental leak. */
    referrerPolicy: { policy: 'no-referrer' },

    /* Cross-Origin-Resource-Policy: same-site stops other websites from
     * embedding our resources directly. */
    crossOriginResourcePolicy: { policy: 'same-site' },

    /* HSTS is HTTPS-only. On localhost it would tell your browser to force
     * https://localhost for months afterwards, which then fails to connect and
     * is genuinely annoying to undo. Enable it when you have a real
     * certificate. */
    hsts: false,
  })
);

/* Do not advertise "X-Powered-By: Express" to the world. Free information for
 * anyone scanning for known framework vulnerabilities; zero benefit to us. */
app.disable('x-powered-by');

/* Trust the loopback proxy only. This affects what express-rate-limit believes
 * the client's IP is. Setting `true` (trust everything) would let anyone forge
 * an X-Forwarded-For header and bypass rate limiting entirely - a common
 * misconfiguration. If you later deploy behind nginx, set this to 1. */
app.set('trust proxy', 'loopback');

/* ===========================================================================
 * 2. BODY PARSERS
 *
 * These handle URL-encoded and JSON bodies. The CV form posts
 * multipart/form-data, which these deliberately ignore - multer handles that
 * inside routes/submissions.js.
 *
 * The `limit` matters: without it, a 500MB JSON body would be buffered into
 * memory before any of our code could object.
 * ======================================================================== */
app.use(express.urlencoded({ extended: false, limit: '32kb' }));
app.use(express.json({ limit: '32kb' }));

/* A tiny request logger. Not a real logging library, but enough to watch what
 * is happening in the terminal while you test. */
app.use((req, res, next) => {
  const startedAt = process.hrtime.bigint();
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - startedAt) / 1e6;
    console.log(
      `${new Date().toISOString()}  ${req.method} ${req.originalUrl}  ` +
        `-> ${res.statusCode}  (${ms.toFixed(1)}ms)`
    );
  });
  next();
});

/* ===========================================================================
 * 3. STATIC FILES  (CSS, JS and icons only)
 *
 * TWO THINGS ARE DELIBERATELY NOT SERVED FROM HERE:
 *
 *   uploads/       - if it were, every CV would be downloadable by anyone who
 *                    guessed a URL. It lives outside public/ for that reason.
 *
 *   index.html     - the CV form. It now sits in private/ and is served only
 *                    through a login-protected route below.
 *
 * NOTE `index: false`. By default express.static answers a request for "/" with
 * public/index.html - BEFORE any of our routes run. Leaving that on while moving
 * the form behind a login would have produced a login gate that anybody could
 * walk straight past by visiting the root. Turning it off is what makes the gate
 * real rather than decorative.
 *
 * The CSS and JS that remain here are genuinely public: they contain layout and
 * fetch calls, no data and no secrets. Serving them unauthenticated means the
 * login page can style itself before anyone has logged in.
 * ======================================================================== */
app.use(
  express.static(path.join(config.projectRoot, 'public'), {
    // Do not serve dotfiles such as a stray .env that ends up in the folder.
    dotfiles: 'ignore',
    // See the note above - this must stay false.
    index: false,
    // In development, tell the browser not to cache, so your edits show up on
    // reload instead of leaving you debugging a stale file for ten minutes.
    maxAge: config.isProduction ? '1h' : 0,
    etag: true,
  })
);

/* ===========================================================================
 * 4. ROUTES
 * ======================================================================== */

/**
 * Health check - is the app up AND can it reach MySQL?
 *
 * Deliberately left unauthenticated. It is the one endpoint a monitoring system
 * needs to reach, and it returns no data about anybody - just whether the process
 * is alive and the database answers.
 */
app.get('/api/health', async (_req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ ok: true, status: 'healthy', database: 'connected' });
  } catch (err) {
    // 503 Service Unavailable: the app is running but a dependency is down.
    res.status(503).json({ ok: false, status: 'unhealthy', database: err.code || 'error' });
  }
});

/**
 * Authentication: the login page and the email-code endpoints.
 *
 * Mounted at the ROOT rather than under /api because /login is a page a browser
 * navigates to, not an API call. The /auth/* endpoints sit alongside it so the
 * whole flow lives under one router.
 *
 * Registered FIRST so /login is reachable without a session. Put the login
 * requirement above it and you get an infinite redirect loop: /login demands a
 * session, sends you to /login, which demands a session...
 */
app.use('/', authRouter);

/* ===========================================================================
 *  THE ADMIN PANEL HAS BEEN REMOVED. This is not an oversight.
 * ===========================================================================
 * There used to be a dashboard at /admin that listed every candidate, decrypted
 * their details, served CV downloads and exported the lot as a CSV. It is gone -
 * the routes, the HTML, its CSS and its JavaScript have all been deleted, not
 * merely protected.
 *
 * WHY DELETED RATHER THAN LOCKED? Because a route that exists can be reached. A
 * middleware ordering mistake, a copied line, a future refactor that mounts the
 * router one level higher - any of those re-exposes it, and the failure is silent.
 * Code that does not exist cannot be reached by any means. That is the only
 * version of "nobody can open it" that actually holds.
 *
 * WHAT THIS COSTS: there is no longer any web endpoint anywhere in this
 * application that returns decrypted personal data. That was the single largest
 * exfiltration surface here - the CSV export decrypted every candidate in one
 * request - and it is now absent rather than guarded.
 *
 * READING THE DATA now happens through local tools, which require the encryption
 * key and leave no network surface at all:
 *
 *     npm run db:show                    decrypted rows, with integrity status
 *     npm run db:raw                     the ciphertext as MySQL stores it
 *     npm run decrypt-file -- --list     stored CVs
 *     npm run decrypt-file -- <name>     recover one CV
 *     db/03_decrypt_at_db_level.sql      decrypt in MySQL Workbench
 *
 * The block below is a tripwire, not a route. If anyone later re-adds an admin
 * router, it will be mounted after this and never receive a request - so the
 * removal cannot be quietly undone.
 * ======================================================================== */
app.all(/^\/(admin|api\/admin)(\/.*)?$/, (req, res) => {
  console.warn(
    `[security] ${new Date().toISOString()}  Blocked request to removed admin ` +
      `surface: ${req.method} ${req.originalUrl}  from ${req.ip}`
  );
  /* Also recorded durably. A console warning scrolls away and dies with the
   * process; somebody probing for /admin is exactly the kind of thing you want to
   * still be able to see next week. The path is included because the specific
   * path attempted tells you whether this was a scanner working through a
   * wordlist or somebody who knew this application used to have an admin panel. */
  audit.record(
    audit.fromRequest(req, {
      eventType: audit.EVENT.ADMIN_SURFACE_PROBED,
      outcome: audit.OUTCOME.DENIED,
      detail: { method: req.method, path: req.originalUrl.slice(0, 200) },
    })
  );
  // 404, not 403: 403 confirms something is there to find. 404 says nothing at
  // all, which is the correct answer about a thing that does not exist.
  res.status(404).json({
    ok: false,
    error: 'Not found.',
  });
});

/**
 * The CV form - now behind the login gate.
 *
 * Served from private/, which express.static does not touch, so there is exactly
 * one code path to this page and it goes through requireLogin.
 */
app.get('/', auth.requireLogin, (_req, res) => {
  res.sendFile(path.join(config.projectRoot, 'private', 'index.html'));
});

/**
 * The submission endpoint - also behind the login gate.
 *
 * Gating the PAGE alone would achieve nothing: the endpoint is what actually
 * writes to the database, and anyone can call it directly with curl. A form
 * behind a login whose API is open is not protected, it just looks protected.
 */
app.use('/api/submissions', auth.requireLogin, auth.requireSameOrigin, submissionsRouter);

/* ===========================================================================
 * 5. 404 - nothing above matched
 * ======================================================================== */
app.use((req, res) => {
  // Give JSON to API callers and HTML to browsers, based on what they asked
  // for. An API client choking on an HTML error page is a needless annoyance.
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ ok: false, error: `No such endpoint: ${req.method} ${req.path}` });
  }
  res.status(404).type('text/plain').send('404 - Not found');
});

/* ===========================================================================
 * 6. CENTRAL ERROR HANDLER
 *
 * Express identifies this as the error handler purely by its FOUR arguments
 * (err, req, res, next). Drop the unused `next` and Express treats it as
 * ordinary middleware and errors stop being caught - a genuinely baffling bug,
 * so the parameter stays even though it is unused.
 * ======================================================================== */
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  // Log the FULL error, with stack trace, for us.
  console.error('[error]', err.stack || err);

  // If the response has already begun streaming (a download that failed
  // midway), we cannot send a status or a JSON body - the headers are gone.
  // All we can do is cut the connection.
  if (res.headersSent) {
    return res.destroy();
  }

  const status = Number.isInteger(err.status) ? err.status : 500;

  /* Send the visitor a GENERIC message. Never the stack trace, never the SQL,
   * never err.message from a database driver.
   *
   * Why: those messages leak table names, file paths, library versions and
   * sometimes credentials - a free map of your system for anyone probing it.
   * In development we do include the detail, because there you are the only
   * person reading it and you need it. */
  const body = {
    ok: false,
    error:
      status === 500
        ? 'Something went wrong on the server. Please try again.'
        : err.message || 'Request failed.',
  };
  if (!config.isProduction && status === 500) {
    body.developerDetail = err.message;
    body.developerCode = err.code;
  }

  res.status(status).json(body);
});

/* ===========================================================================
 * STARTUP
 *
 * We check our dependencies BEFORE accepting traffic. A server that starts
 * happily and then fails on the first request is much harder to debug than one
 * that refuses to start and tells you why.
 * ======================================================================== */
async function start() {
  try {
    console.log('\n--- CV Collector starting ---');

    // (a) Make sure the uploads folder exists and is writable.
    const uploadDir = await storage.ensureUploadDir();
    console.log(`  uploads folder : ${uploadDir}`);

    // (b) Make sure MySQL is reachable and our tables are there.
    const info = await db.verifyConnection();
    console.log(`  MySQL          : ${info.version} on ${config.db.host}:${config.db.port}`);
    console.log(`  database       : ${info.db}`);
    console.log(`  connected as   : ${info.user}`);

    /* Refuse traffic when the durable audit history is already inconsistent.
     *
     * Checking only when an operator remembers to run `audit:verify` leaves a
     * dangerous gap: a shortened/rewound chain could be accepted and then signed
     * afresh by the next application append. Startup is the last safe point at
     * which no new activity has been accepted yet, so a fatal verification result
     * stops the process here.
     */
    const auditState = await audit.verifyChain();
    if (!auditState.ok) {
      const fatal = auditState.problems.filter((problem) => problem.severity !== 'warning');
      const summary = fatal
        .slice(0, 5)
        .map((problem) => `[${problem.kind}] ${problem.detail}`)
        .join('\n  ');
      const err = new Error(
        `Audit integrity verification failed; the server will not accept traffic.\n` +
          `  ${summary}\n` +
          `Run: npm run audit:verify`
      );
      err.code = 'AUDIT_INTEGRITY_FAILED';
      throw err;
    }
    console.log(`  audit chain    : verified (${auditState.entries} entries)`);

    /* (c) Report the authentication state.
     *
     * Printed at startup, loudly, because a server that is running but that
     * nobody can log into looks identical to a working one until you try. Better
     * to say so before the first attempt than to let someone debug a login that
     * was never configured. */
    /* (c) Refuse to start in production with the console fallback active.
     *
     * Deliberately before the port opens. Printing login codes to a log file is a
     * fine convenience on a laptop and an outright vulnerability on a live host -
     * anyone who can read that file can sign in. So it fails loudly rather than
     * degrading quietly. */
    mailer.assertSafeForEnvironment();

    console.log(`  encryption     : AES-256-CBC, key loaded, separated sub-keys derived`);
    console.log(`  admin panel    : REMOVED - no web endpoint returns decrypted data`);

    const accounts = config.auth.allowedHashes.length;
    if (accounts === 0) {
      console.log(`  login          : email code, but NO authorised accounts`);
    } else {
      console.log(
        `  login          : 6-digit email code, ${accounts} authorised ` +
          `address${accounts === 1 ? '' : 'es'}`
      );
    }

    /* Both timeouts, printed together. An operator debugging "it keeps logging me
     * out" needs to see the idle window, and one debugging "it never logs me out"
     * needs to see that there IS one - a value only visible in .env gets forgotten
     * by both. */
    console.log(
      `  sessions       : ${config.session.idleSeconds / 60} min idle timeout, ` +
        `${config.session.ttlSeconds / 3600} h absolute cap, epoch ${config.session.epoch}`
    );

    if (config.smtp.configured) {
      /* Check SMTP now rather than on the first login. A wrong password or a
       * blocked port otherwise shows up as a code that silently never arrives,
       * which is a miserable thing to debug from the browser side. */
      const smtp = await mailer.verifyConnection();
      if (smtp.ok) {
        console.log(`  email          : SMTP ${config.smtp.host}:${config.smtp.port} - connected`);
      } else {
        console.log(
          `  email          : SMTP ${config.smtp.host}:${config.smtp.port} - ` +
            `FAILED (${smtp.reason})`
        );
      }
    } else {
      console.log(`  email          : not configured - codes go to THIS CONSOLE`);
    }

    // (d) Only now open the port.
    const server = app.listen(config.port, () => {
      console.log(`\n  Open this      : http://localhost:${config.port}/`);
      console.log(
        `  ${DIM_ARROW} not signed in -> login page. signed in -> the CV form.`
      );
      console.log(`  Health check   : http://localhost:${config.port}/api/health`);
      console.log(`\n  Read the data  : npm run db:show    (decrypted, local only)`);
      console.log(`                   npm run db:raw     (the ciphertext)`);

      if (config.auth.allowedHashes.length === 0) {
        console.log(
          `\n  ${'-'.repeat(66)}\n` +
            `  NO ADDRESSES ARE AUTHORISED, so nobody can sign in - including you.\n` +
            `  An empty allowlist fails CLOSED. It never means "allow everyone".\n` +
            `\n` +
            `  Fix:  npm run vault:authorize\n` +
            `  ${'-'.repeat(66)}`
        );
      } else if (!config.smtp.configured) {
        console.log(
          `\n  ${'-'.repeat(66)}\n` +
            `  NO EMAIL CONFIGURED - and login still works.\n` +
            `\n` +
            `  Enter your address at /login and the six-digit code will be\n` +
            `  printed HERE, in this terminal, and appended to\n` +
            `  logs/login-codes.enc (encrypted; ENCRYPTION_KEY required).\n` +
            `\n` +
            `  That is the development fallback. It refuses to run when\n` +
            `  NODE_ENV=production, because a code in a log file means anyone\n` +
            `  who can read that file can sign in.\n` +
            `\n` +
            `  To send real email instead: SETUP-EMAIL-LOGIN.md\n` +
            `  ${'-'.repeat(66)}`
        );
      }

      console.log(`\n  Press Ctrl+C to stop.\n`);
    });

    /* GRACEFUL SHUTDOWN.
     *
     * On Ctrl+C, stop accepting new connections, let in-flight requests finish,
     * then close the MySQL pool. Killing the process outright can abort a
     * transaction halfway or leave connections that MySQL holds open until they
     * time out. */
    const shutdown = async (signal) => {
      console.log(`\n${signal} received - shutting down gracefully...`);
      server.close(async () => {
        try {
          await db.close();
          console.log('MySQL pool closed. Goodbye.');
          process.exit(0);
        } catch (err) {
          console.error('Error during shutdown:', err.message);
          process.exit(1);
        }
      });
      // Safety net: if something hangs, do not wait forever.
      setTimeout(() => {
        console.error('Shutdown timed out after 10s - forcing exit.');
        process.exit(1);
      }, 10_000).unref();
    };

    process.on('SIGINT', () => shutdown('SIGINT')); // Ctrl+C
    process.on('SIGTERM', () => shutdown('SIGTERM')); // kill / container stop
  } catch (err) {
    /* Turn the common startup failures into instructions rather than stack
     * traces. This is the difference between a beginner getting unstuck in ten
     * seconds and giving up. */
    console.error('\n*** FAILED TO START ***\n');

    if (err.code === 'ECONNREFUSED') {
      console.error(`Could not reach MySQL at ${config.db.host}:${config.db.port}.`);
      console.error('Check:');
      console.error('  1. Is the MySQL service running?   (services.msc -> MySQL80)');
      console.error(`  2. Is the port right? Yours is 3307, not the usual 3306.`);
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error(`MySQL rejected the username or password for "${config.db.user}".`);
      console.error('Check DB_USER and DB_PASSWORD in the encrypted app vault.');
    } else if (err.code === 'ER_BAD_DB_ERROR') {
      console.error(`The database "${config.db.database}" does not exist yet.`);
      console.error('Create it by running:   npm run db:setup');
    } else if (err.code === 'EACCES' || err.code === 'EPERM') {
      console.error(`No permission to write to the uploads folder.`);
    } else if (err.code === 'EADDRINUSE') {
      console.error(`Port ${config.port} is already in use.`);
      console.error('Either stop the other program, or update PORT through the vault workflow.');
    } else {
      console.error(err.message);
    }

    console.error('');
    process.exit(1);
  }
}

/* Last-resort safety nets. If a promise rejection or exception escapes
 * everything above, log it loudly. An unhandled rejection leaves Node in an
 * undefined state, so exiting is safer than pretending all is well. */
process.on('unhandledRejection', (reason) => {
  console.error('[fatal] Unhandled promise rejection:', reason);
  process.exit(1);
});
process.on('uncaughtException', (err) => {
  console.error('[fatal] Uncaught exception:', err);
  process.exit(1);
});

start();

module.exports = app;
