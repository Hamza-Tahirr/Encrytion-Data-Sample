#!/usr/bin/env node
/**
 * Prove that login codes actually reach an inbox.
 *
 *     npm run mail:test                 -> sends to TEST_ALLOWED_EMAIL
 *     npm run mail:test -- you@x.com    -> sends to that address instead
 *
 * WHY THIS EXISTS
 *
 * The server already calls mailer.verifyConnection() at startup, and prints
 * "connected" when it succeeds. That is genuinely useful - it catches a wrong app
 * password and a firewalled port - but it proves less than it appears to. verify()
 * completes the TLS handshake and the SMTP AUTH exchange and then stops. It never
 * submits a message.
 *
 * Everything that goes wrong AFTER authentication is invisible to it:
 *
 *   - the provider rejecting the From address because it is not the authenticated
 *     mailbox, or is not a verified sender/domain
 *   - the recipient's server rejecting the message at RCPT TO
 *   - Workspace/Exchange routing rules bouncing automated mail
 *   - the message being accepted and then filed as spam
 *
 * So "connected" and "delivers" are two different claims. This script makes the
 * second one, by actually sending and reporting what the receiving server said.
 *
 * It deliberately does NOT go through the login endpoint. Requesting a real code
 * over HTTP would consume one of OTP_MAX_REQUESTS_PER_WINDOW and start the
 * OTP_RESEND_COOLDOWN_SECONDS timer, so testing the mail path would lock you out of
 * the login you were about to try. This talks to SMTP directly and leaves the OTP
 * store and the rate limiter untouched.
 *
 * It builds its transport from config.smtp - the same values the app uses - rather
 * than re-reading the environment, so there is no second copy of the settings to
 * drift out of step.
 */
'use strict';

const nodemailer = require('nodemailer');
const config = require('../src/config');

/* ANSI colours, skipped when the output is redirected to a file. */
const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);

function fail(message, hints = []) {
  console.error(`\n  ${red('FAILED')}  ${message}\n`);
  for (const hint of hints) console.error(`  - ${hint}`);
  console.error('');
  process.exit(1);
}

/* Which address to send to. An explicit argument wins; otherwise fall back to the
 * one address we know is meant to work, TEST_ALLOWED_EMAIL. The recipient is NOT
 * required to be on the login allowlist - this tests mail delivery, not authorisation
 * - but defaulting to the allowlisted address means the common case needs no argument. */
const target = (process.argv[2] || config.test.allowedEmail || '').trim();

console.log(`\n${bold('SMTP delivery test')}`);

if (!config.smtp.configured) {
  fail('SMTP is not configured, so login codes go to the console, not to email.', [
    'Set SMTP_HOST, SMTP_USER and SMTP_PASSWORD in the encrypted app vault.',
    'See SETUP-EMAIL-LOGIN.md for Gmail / Google Workspace, Mailtrap and SendGrid.',
  ]);
}

if (!target) {
  fail('No recipient. Pass one, or set TEST_ALLOWED_EMAIL in the encrypted app vault.', [
    'npm run mail:test -- you@example.com',
  ]);
}

console.log(`  host      : ${config.smtp.host}:${config.smtp.port}`);
console.log(`  from      : ${config.smtp.from}`);
console.log(`  to        : ${target}`);
console.log(`  auth user : ${config.smtp.user || dim('(none - unauthenticated relay)')}`);
console.log('');

/* Mirrors src/mailer.js: implicit TLS on 465, STARTTLS on everything else. */
const transport = nodemailer.createTransport({
  host: config.smtp.host,
  port: config.smtp.port,
  secure: config.smtp.port === 465,
  requireTLS: config.smtp.port !== 465,
  tls: { minVersion: 'TLSv1.2' },
  auth: config.smtp.user ? { user: config.smtp.user, pass: config.smtp.password } : undefined,
});

(async () => {
  /* --- Step 1: can we authenticate at all? ------------------------------- */
  process.stdout.write('  1. connect and authenticate ... ');
  try {
    await transport.verify();
    console.log(green('ok'));
  } catch (err) {
    console.log(red('failed'));
    fail(err.message, [
      'Wrong password? A Google App Password is 16 characters with the spaces REMOVED,',
      '  and it is not the account password. Regenerate at',
      '  https://myaccount.google.com/apppasswords',
      'Microsoft 365 disables SMTP AUTH for most tenants - a tenant admin must enable it.',
      'Port 587 blocked by a firewall or VPN gives the same symptom.',
    ]);
  }

  /* --- Step 2: does a message actually get accepted? --------------------- */
  process.stdout.write('  2. submit a real message  ... ');
  let info;
  try {
    info = await transport.sendMail({
      from: config.smtp.from,
      to: target,
      subject: `${config.appName} - SMTP test (this is NOT a login code)`,
      text: [
        'This is a delivery test for the CV Collector login system.',
        '',
        'There is no code in this message. It was sent by:',
        '',
        '    npm run mail:test',
        '',
        'If you are reading this, real login codes will arrive the same way.',
        'Go to the app, enter your address, and the six-digit code will be here.',
        '',
        'If this landed in Spam, mark it as "not spam" so the codes do not follow it',
        'there.',
        '',
        '-- ',
        config.appName,
      ].join('\n'),
      headers: {
        'X-Auto-Response-Suppress': 'All',
        'Auto-Submitted': 'auto-generated',
      },
    });
    console.log(green('ok'));
  } catch (err) {
    console.log(red('failed'));
    fail(err.message, [
      'Authentication worked, so this is about the message, not the credentials.',
      'A provider rejecting the From address is the usual cause: SMTP_FROM must',
      '  normally be the authenticated mailbox itself, or a verified sender.',
      'A rejection naming the recipient means the receiving server refused it.',
    ]);
  }

  /* What the receiving server actually said. `accepted` is the list of recipients it
   * took responsibility for - an empty list with no thrown error means nothing was
   * delivered, which is worth reporting loudly. */
  console.log('');
  console.log(`  message id : ${info.messageId}`);
  if (info.accepted && info.accepted.length) {
    console.log(`  accepted   : ${green(info.accepted.join(', '))}`);
  }
  if (info.rejected && info.rejected.length) {
    console.log(`  rejected   : ${red(info.rejected.join(', '))}`);
  }
  if (info.response) {
    console.log(`  server said: ${dim(info.response)}`);
  }

  const delivered = info.accepted && info.accepted.length > 0;

  console.log('');
  if (delivered) {
    console.log(`  ${green('DELIVERED')} - the login code path works end to end.`);
    console.log('');
    console.log('  Now open the app, enter your address, and the code will arrive by email.');
    console.log(`  ${dim('Check the Spam folder if it is not in the inbox within a minute.')}`);
  } else {
    console.log(`  ${red('NOT DELIVERED')} - the server accepted the connection but took no`);
    console.log('  recipient. Nothing will arrive. Check the rejected list above.');
  }
  console.log('');

  transport.close();
  process.exit(delivered ? 0 : 1);
})().catch((err) => {
  fail(err.message);
});
