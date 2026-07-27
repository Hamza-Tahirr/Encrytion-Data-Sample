/**
 * mailer.js
 * ---------------------------------------------------------------------------
 * Sends the login code by email.
 *
 * ===========================================================================
 *  IT WORKS WITHOUT SMTP, ON PURPOSE
 * ===========================================================================
 * If no SMTP settings are configured, this falls back to writing the code to the
 * server console and to `logs/login-codes.log`. The application is then fully
 * usable immediately - you can log in and see the whole flow before you have
 * arranged an email provider.
 *
 * That matters. The previous version of this project used Google Sign-In, which
 * could not work at all until an OAuth client existed in the Google Cloud
 * Console. A login you cannot use until an external service is configured is a
 * dead end; a login that degrades to "the code is in your terminal" is not.
 *
 * ===========================================================================
 *  THE DEV FALLBACK IS NOT SAFE FOR PRODUCTION, AND SAYS SO
 * ===========================================================================
 * Writing login codes to a log file means anyone who can read that file can log
 * in. That is fine on your own machine and unacceptable anywhere else, so:
 *
 *   * The fallback REFUSES to run when NODE_ENV=production. The server will not
 *     start rather than quietly print codes on a live host.
 *   * The log file is git-ignored.
 *   * Every fallback write carries a warning banner.
 *
 * A convenience that fails safe is a convenience. One that fails open is a
 * vulnerability with a friendly name.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const config = require('./config');

const LOG_DIR = path.join(config.projectRoot, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'login-codes.log');

/* Built lazily on first send. Creating a transport opens no connection, but
 * requiring nodemailer at module load would pull it in even when SMTP is not
 * configured and the fallback is all that will ever run. */
let transport = null;

function getTransport() {
  if (transport) return transport;

  // Required here rather than at the top of the file - see above.
  const nodemailer = require('nodemailer');

  transport = nodemailer.createTransport({
    host: config.smtp.host,
    port: config.smtp.port,
    /* `secure` means "TLS from the first byte", which is port 465. On 587 the
     * connection starts plain and upgrades with STARTTLS, so secure must be
     * false there - nodemailer negotiates the upgrade itself. Setting it wrong is
     * the most common cause of "connection timeout" against a working server. */
    secure: config.smtp.port === 465,
    auth: config.smtp.user
      ? { user: config.smtp.user, pass: config.smtp.password }
      : undefined,
    /* Fail rather than hang. Without these, an unreachable SMTP host leaves the
     * send promise pending forever - and because the caller deliberately does not
     * await it (see routes/auth.js), the failure would never surface at all. */
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 20_000,
  });

  return transport;
}

/* ===========================================================================
 * The message
 * ======================================================================== */

function buildSubject(code) {
  /* The code is in the SUBJECT as well as the body, deliberately: it shows in the
   * notification preview, so the common case needs no email opened at all.
   *
   * The trade-off is real and worth naming - a subject line is more visible on a
   * lock screen or a shared monitor than the body is. With a ten-minute lifetime
   * and a five-attempt cap, the convenience wins here. For a banking application
   * it would not. */
  return `${code} is your ${config.appName} login code`;
}

function buildText(code, expiresInMinutes) {
  return [
    `Your ${config.appName} login code is:`,
    '',
    `    ${code}`,
    '',
    `It expires in ${expiresInMinutes} minutes and can be used once.`,
    '',
    'If you did not try to sign in, you can ignore this message - somebody',
    'entered your address, but without this code they cannot get in.',
    '',
    '-- ',
    `${config.appName}`,
  ].join('\n');
}

function buildHtml(code, expiresInMinutes) {
  /* Deliberately plain, table-free HTML with inline styles.
   *
   * No external CSS or images: email clients strip <style> blocks
   * unpredictably, and a remote image would tell us when the message was opened,
   * which is tracking nobody asked for. `letter-spacing` makes the six digits
   * easy to read and to retype. */
  return `<!DOCTYPE html>
<html><body style="margin:0;padding:24px;background:#f4f5f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#1a1c21;">
  <div style="max-width:440px;margin:0 auto;background:#ffffff;border:1px solid #dfe1e6;border-radius:10px;padding:28px;">
    <h1 style="margin:0 0 6px;font-size:18px;font-weight:650;">Your login code</h1>
    <p style="margin:0 0 22px;font-size:14px;color:#6b7280;">${config.appName}</p>

    <div style="font-size:34px;font-weight:700;letter-spacing:9px;text-align:center;padding:18px 0;background:#f4f5f7;border-radius:8px;font-family:Consolas,Menlo,monospace;">
      ${code}
    </div>

    <p style="margin:22px 0 0;font-size:13px;color:#6b7280;">
      Expires in ${expiresInMinutes} minutes. Can be used once.
    </p>
    <p style="margin:14px 0 0;font-size:13px;color:#6b7280;">
      If you did not try to sign in you can ignore this message &mdash; somebody
      entered your address, but without this code they cannot get in.
    </p>
  </div>
</body></html>`;
}

/* ===========================================================================
 * The dev fallback
 * ======================================================================== */

async function writeToConsoleAndLog(to, code, expiresInMinutes) {
  const line = [
    '',
    '  ' + '='.repeat(64),
    '  LOGIN CODE (no SMTP configured - this is the development fallback)',
    '  ' + '='.repeat(64),
    `    to      : ${to}`,
    `    CODE    : ${code}`,
    `    expires : ${expiresInMinutes} minutes`,
    '  ' + '='.repeat(64),
    '  Configure SMTP_* in .env to send this by email instead.',
    '  ' + '='.repeat(64),
    '',
  ].join('\n');

  console.log(line);

  /* Also append to a file, because a code that scrolls off the terminal while you
   * were reading the browser is genuinely annoying. Git-ignored. */
  try {
    await fsp.mkdir(LOG_DIR, { recursive: true });
    await fsp.appendFile(
      LOG_FILE,
      `${new Date().toISOString()}  to=${to}  code=${code}  expires_in=${expiresInMinutes}m\n`,
      'utf8'
    );
  } catch (err) {
    // Not being able to write the log must never break the login.
    console.error(`[mailer] Could not write ${LOG_FILE}: ${err.message}`);
  }
}

/* ===========================================================================
 * Public API
 * ======================================================================== */

/**
 * Send a login code.
 *
 * Resolves with a short description of what happened. Rejects only on a real
 * send failure - the caller decides whether that matters. It deliberately does
 * NOT await this before responding to the browser; see routes/auth.js for why
 * that is a security property rather than an optimisation.
 */
async function sendLoginCode(to, code) {
  const expiresInMinutes = Math.round(config.otp.ttlSeconds / 60);

  if (!config.smtp.configured) {
    await writeToConsoleAndLog(to, code, expiresInMinutes);
    return { via: 'console' };
  }

  const info = await getTransport().sendMail({
    from: config.smtp.from,
    to,
    subject: buildSubject(code),
    text: buildText(code, expiresInMinutes),
    html: buildHtml(code, expiresInMinutes),
    /* Ask well-behaved clients not to auto-reply and not to index the message. */
    headers: {
      'X-Auto-Response-Suppress': 'All',
      'Auto-Submitted': 'auto-generated',
    },
  });

  return { via: 'smtp', messageId: info.messageId };
}

/**
 * Check the SMTP connection. Called at startup when SMTP is configured.
 *
 * Worth doing: a wrong password or a blocked port otherwise shows up as a login
 * that silently never delivers, which is a miserable thing to debug from the
 * browser side.
 */
async function verifyConnection() {
  if (!config.smtp.configured) return { ok: false, reason: 'not configured' };
  try {
    await getTransport().verify();
    return { ok: true };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
}

/**
 * Refuse to start in production with the console fallback active.
 *
 * Called from server.js before the port opens. This is the one place the
 * convenience is not allowed to apply, because "codes are printed to a log file"
 * on a live host means anyone who can read that file can sign in.
 */
function assertSafeForEnvironment() {
  if (config.isProduction && !config.smtp.configured) {
    throw new Error(
      'NODE_ENV=production but no SMTP is configured.\n' +
        '  The development fallback writes login codes to the console and to\n' +
        `  ${LOG_FILE} - anyone who can read that can sign in.\n` +
        '  Refusing to start. Configure SMTP_HOST / SMTP_PORT / SMTP_USER /\n' +
        '  SMTP_PASSWORD in .env, or run with NODE_ENV=development.'
    );
  }
}

module.exports = {
  sendLoginCode,
  verifyConnection,
  assertSafeForEnvironment,
  LOG_FILE,
};
