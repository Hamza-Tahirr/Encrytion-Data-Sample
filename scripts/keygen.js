/**
 * scripts/keygen.js
 * ---------------------------------------------------------------------------
 *   npm run keygen              Generate a new 256-bit master key
 *   npm run key:show            Show the DERIVED key that MySQL needs
 *
 * Two separate jobs, deliberately kept in one place so the relationship between
 * the master key and the derived keys is visible.
 */

'use strict';

const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const YELLOW = '\x1b[33m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const RESET = '\x1b[0m';

/* ===========================================================================
 * --show : print the AES key for pasting into MySQL
 * ======================================================================== */
function showDerivedKey() {
  // Loading config validates the key in the unlocked vault and builds the key ring, so any
  // problem with it surfaces here with a clear message.
  const config = require('../src/config');

  if (!config.encryption.enabled) {
    console.error(
      `\n${RED}Encryption is switched off (ENCRYPTION_ENABLED=false in the app vault).${RESET}\n`
    );
    process.exit(1);
  }

  const hex = cryptoModule.encryptionKeyHex(config.encryption.keys);

  console.log(`\n${BOLD}The AES-256 key for decrypting inside MySQL${RESET}`);
  console.log(`${DIM}${'='.repeat(70)}${RESET}\n`);
  console.log(`${GREEN}${hex}${RESET}\n`);

  console.log(`${BOLD}Paste this into MySQL Workbench:${RESET}\n`);
  console.log(`  SET @key = UNHEX('${hex}');`);
  console.log(`  SET block_encryption_mode = 'aes-256-cbc';`);
  console.log(`  `);
  console.log(`  SELECT id,`);
  console.log(`         CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR) AS first_name,`);
  console.log(`         CAST(AES_DECRYPT(email_ct,      @key, email_iv)      AS CHAR) AS email`);
  console.log(`    FROM candidates;\n`);

  console.log(`${DIM}Ready-made queries: db/03_decrypt_at_db_level.sql${RESET}\n`);

  console.log(`${YELLOW}${BOLD}Three things to understand about this key:${RESET}`);
  console.log(
    `${YELLOW}  1. It is NOT the master ENCRYPTION_KEY. It is a sub-key derived from it`
  );
  console.log(`     with HKDF. Deriving means this key can decrypt field values but cannot`);
  console.log(`     compute blind indexes or forge MACs - the least authority needed.`);
  console.log(`  2. Typing it into a query puts it in MySQL's general log, the slow query`);
  console.log(`     log, and SHOW PROCESSLIST. On a shared or logged server, assume anyone`);
  console.log(`     with DB access can now read it. Use this for occasional inspection on`);
  console.log(`     your own machine, not as a routine access path.`);
  console.log(
    `  3. MySQL can decrypt but cannot verify the HMAC, so an AES_DECRYPT result is`
  );
  console.log(`     unauthenticated - it will happily return garbage from a tampered row.`);
  console.log(`     The application checks the MAC; a raw SQL query does not.${RESET}\n`);
}

/* ===========================================================================
 * default : generate a brand new master key
 * ======================================================================== */
function generateNewKey() {
  const key = cryptoModule.generateMasterKey();
  const hex = key.toString('hex');
  const base64 = key.toString('base64');

  console.log(`\n${BOLD}New 256-bit master encryption key${RESET}`);
  console.log(`${DIM}${'='.repeat(70)}${RESET}\n`);
  console.log(`${BOLD}For initial setup only, put this in the staging .env:${RESET}\n`);
  console.log(`${GREEN}ENCRYPTION_KEY=${hex}${RESET}\n`);
  console.log(`${DIM}(base64 form, if you prefer it: ${base64})${RESET}\n`);

  console.log(`${DIM}32 random bytes from the OS entropy pool via crypto.randomBytes.`);
  console.log(`Eleven purpose-specific sub-keys are derived with HKDF at startup:`);
  console.log(`  field/file encryption, blind index, row/file integrity, file fingerprint,`);
  console.log(`  session signing, login allowlist, one-time codes, audit actor index,`);
  console.log(`  audit chain, backup encryption, and backup authentication.${RESET}\n`);

  console.log(`${RED}${BOLD}!!! READ THIS BEFORE YOU DO ANYTHING ELSE !!!${RESET}\n`);
  console.log(
    `${RED}${BOLD}If you lose this key, every encrypted row and every stored CV is gone`
  );
  console.log(`forever.${RESET} There is no recovery, no reset link, no support ticket. That is`);
  console.log(`not a flaw - it is the entire point of encryption. A 256-bit key cannot be`);
  console.log(`brute-forced by anyone, including you.\n`);
  console.log(`${BOLD}So, right now:${RESET}`);
  console.log(`  * Put it in the one-time staging .env, then run the verified vault cutover`);
  console.log(`  * Keep a copy somewhere safe and OFFLINE - a password manager entry,`);
  console.log(`    or written down in a drawer. Not in the repository. Not in a chat.`);
  console.log(`  * Back the key up separately from the database backup. A backup of both`);
  console.log(`    in one place means one breach loses everything.\n`);
  console.log(`${YELLOW}${BOLD}And if you already have encrypted data:${RESET}`);
  console.log(`${YELLOW}Do NOT simply paste this over your existing ENCRYPTION_KEY. Existing rows`);
  console.log(`were encrypted with the OLD key and would become unreadable. Safe rotation`);
  console.log(`must migrate every encrypted, MACed and indexed artefact plus its external`);
  console.log(`checkpoint. This release deliberately refuses rotation until that complete,`);
  console.log(`rollback-safe migration exists. See the prerequisites and recovery guide:\n`);
  console.log(`    npm run key:rotate -- --help${RESET}\n`);
}

/* ===========================================================================
 * main
 * ======================================================================== */
const args = process.argv.slice(2);

if (args.includes('--show') || args.includes('--mysql')) {
  showDerivedKey();
} else if (args.includes('--help') || args.includes('-h')) {
  console.log(`
Usage:
  npm run keygen              Generate a new 256-bit master key
  npm run key:show            Unlock and print the derived AES key for MySQL

Related:
  npm run key:rotate -- --help
                              Show the fail-closed rotation safety/recovery guide
`);
} else {
  generateNewKey();
}
