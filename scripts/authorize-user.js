/**
 * scripts/authorize-user.js
 * ---------------------------------------------------------------------------
 *   npm run authorize -- someone@example.com
 *   npm run authorize -- --list
 *   npm run authorize -- --check someone@example.com
 *
 * Turns an email address into the opaque hash that goes in AUTHORIZED_USERS.
 *
 * ===========================================================================
 *  THE POINT OF THIS SCRIPT
 * ===========================================================================
 * The requirement was that the authorised email address must not be readable
 * anywhere in the code or the configuration. So .env stores this:
 *
 *     AUTHORIZED_USERS=3f8a1c...e91b
 *
 * instead of this:
 *
 *     AUTHORIZED_USERS=someone@example.com
 *
 * Someone who reads the repository, the config, or even the whole disk learns
 * nothing about who is allowed in. At login the app hashes whatever email Google
 * returned and compares hashes.
 *
 * ===========================================================================
 *  WHY THIS IS AN HMAC AND NOT A PLAIN SHA-256
 * ===========================================================================
 * Because a work email is guessable. Given `sha256(...)` in a config file and
 * knowledge of the domain, an attacker generates hashes for
 * firstname.lastname@company.com and a few hundred obvious variants, and matches
 * in under a second. A plain hash of low-entropy input protects nothing - this is
 * the same reason unsalted password hashes fail.
 *
 * The HMAC is keyed with a sub-key derived from ENCRYPTION_KEY. Without that key
 * an attacker cannot compute a single candidate hash, so the value is genuinely
 * opaque rather than merely encoded.
 *
 * CONSEQUENCE WORTH KNOWING: change ENCRYPTION_KEY and every entry in
 * AUTHORIZED_USERS becomes meaningless - the hashes were computed with the old
 * key. `npm run key:rotate` does not fix this, because it has no way to know
 * which addresses the hashes came from. After rotating, re-run this script for
 * each authorised person. It is in the guide, and it is the one thing about this
 * design that will catch you out.
 *
 * ===========================================================================
 *  WHAT THIS CANNOT DO - be clear about it
 * ===========================================================================
 * It cannot stop someone who can EDIT .env from adding their own address. Nothing
 * can: whoever controls the deployment controls the application. Claiming
 * otherwise would be a lie.
 *
 * What it does achieve:
 *   * The existing authorised address is unreadable.
 *   * Adding one requires BOTH write access to .env AND the encryption key.
 *   * Every login attempt, allowed or denied, is written to the server log - so
 *     a new address appearing there is a visible record that something changed.
 */

'use strict';

const config = require('../src/config');
const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

const keys = config.encryption.keys;

/** Same shape as the server's own validator, so a typo is caught here. */
const EMAIL_PATTERN =
  /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;

function usage() {
  console.log(`
${BOLD}Authorise a Google account to sign in${RESET}

  npm run authorize -- someone@example.com     generate the hash for .env
  npm run authorize -- --check someone@...     is this address already allowed?
  npm run authorize -- --list                  how many entries are configured

The email itself is never stored - only a keyed HMAC of it.
`);
}

function addUser(email) {
  if (!EMAIL_PATTERN.test(email)) {
    console.error(`\n${RED}"${email}" does not look like a valid email address.${RESET}\n`);
    process.exit(1);
  }

  const hash = cryptoModule.allowlistHash(keys, email);
  const already = config.auth.allowedHashes.includes(hash);

  console.log(`\n${BOLD}Authorisation hash${RESET}`);
  console.log(`${DIM}${'='.repeat(72)}${RESET}\n`);
  console.log(`  ${GREEN}${hash}${RESET}\n`);

  if (already) {
    console.log(`  ${YELLOW}This address is ALREADY in AUTHORIZED_USERS. Nothing to do.${RESET}\n`);
    return;
  }

  const existing = config.auth.allowedHashes;
  const combined = existing.length > 0 ? `${existing.join(',')},${hash}` : hash;

  console.log(`${BOLD}Put this line in .env:${RESET}\n`);
  console.log(`AUTHORIZED_USERS=${combined}\n`);

  if (existing.length > 0) {
    console.log(
      `${DIM}(that keeps the ${existing.length} existing entr${existing.length === 1 ? 'y' : 'ies'} ` +
        `and appends the new one - comma separated, no spaces)${RESET}\n`
    );
  }

  console.log(`${DIM}Then restart the server. The change takes effect immediately -`);
  console.log(`existing sessions are re-checked against this list on every request,`);
  console.log(`so removing an entry logs that person out within one request.${RESET}\n`);

  console.log(`${YELLOW}${BOLD}Note:${RESET} ${YELLOW}this hash is tied to the current ENCRYPTION_KEY.`);
  console.log(`If you ever change or rotate that key, every entry here stops matching`);
  console.log(`and you must re-run this script for each authorised person.${RESET}\n`);
}

function checkUser(email) {
  const hash = cryptoModule.allowlistHash(keys, email);
  const allowed = cryptoModule.isAllowlisted(keys, email, config.auth.allowedHashes);

  console.log(`\n  address : ${email}`);
  console.log(`  hash    : ${hash}`);
  console.log(
    `  status  : ${allowed ? `${GREEN}${BOLD}AUTHORISED${RESET}` : `${RED}${BOLD}NOT authorised${RESET}`}\n`
  );
  if (!allowed) {
    console.log(`${DIM}  To authorise: npm run authorize -- ${email}${RESET}\n`);
  }
}

function listUsers() {
  const n = config.auth.allowedHashes.length;

  console.log(`\n${BOLD}Configured authorisations${RESET}\n`);

  if (n === 0) {
    console.log(`  ${RED}None. Nobody can sign in.${RESET}`);
    console.log(`\n  Add the first one:  npm run authorize -- you@example.com\n`);
    return;
  }

  console.log(`  ${n} entr${n === 1 ? 'y' : 'ies'}:\n`);
  config.auth.allowedHashes.forEach((hash, index) => {
    console.log(`    ${index + 1}. ${hash}`);
  });

  /* We cannot print the addresses, and that is the entire design - an HMAC is
   * one-way. To find out whether a particular address is on the list, hash it
   * and compare, which is what --check does. */
  console.log(
    `\n${DIM}  The addresses themselves cannot be shown - the hash is one-way, which is`
  );
  console.log(`  the whole point. To test a specific address:`);
  console.log(`      npm run authorize -- --check someone@example.com${RESET}\n`);
}

/* ===========================================================================
 * main
 * ======================================================================== */
const args = process.argv.slice(2);

if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
  usage();
} else if (args[0] === '--list') {
  listUsers();
} else if (args[0] === '--check') {
  if (!args[1]) {
    console.error(`\n${RED}--check needs an email address.${RESET}\n`);
    process.exit(1);
  }
  checkUser(args[1]);
} else {
  addUser(args[0]);
}
