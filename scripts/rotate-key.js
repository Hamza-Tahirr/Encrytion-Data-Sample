/**
 * scripts/rotate-key.js
 * ---------------------------------------------------------------------------
 * SAFETY GATE: master-key rotation is deliberately disabled in this release.
 *
 * This is not a placeholder implementation. It replaces an older rotator that
 * committed candidates and resumes one row at a time but did not migrate every
 * other value derived from ENCRYPTION_KEY. A failure could leave a mixed-key
 * database, while a successful-looking run still invalidated:
 *
 *   - encrypted audit actors/details, row MACs, chain hashes and both heads
 *   - audit actor blind indexes
 *   - AUTHORIZED_USERS hashes
 *   - every existing session and outstanding login-code challenge
 *   - logs/login-codes.enc
 *   - the ability to open backups with the replacement key
 *
 * A key change is safe only as one offline migration with a complete rollback
 * path. Until that migration exists, refusing before config, DB, or filesystem
 * modules are loaded is materially safer than a partial "best effort" rewrite.
 *
 * IMPORTANT PROPERTIES OF THIS FILE
 *
 *   1. `--help` is handled without loading src/config.js. Help therefore works
 *      even if the app vault is missing or broken.
 *   2. No key is accepted on the command line. Command-line secrets leak into
 *      shell history and can be visible in process listings.
 *   3. No application module, DB driver, or filesystem module is imported. Every
 *      non-help invocation exits before anything can be read or changed.
 *   4. No supplied argument is echoed, so a legacy invocation cannot print its
 *      secret into a terminal or CI log.
 */

'use strict';

const REFUSED_EXIT = 2;

const HELP = `
Encryption master-key rotation (safety gate)

  npm run key:rotate -- --help

ROTATION IS DISABLED IN THIS RELEASE

The master key derives independent keys for fields/files, row integrity,
fingerprints, sessions, login allowlisting, one-time codes, audit actors, the
audit chain, and backup archives. The previous rotator migrated only candidate
and resume data, so it could silently leave the application and audit history
unusable. It has been replaced with this fail-closed command.

Do not edit ENCRYPTION_KEY and do not use the old --new-key command-line option.
Keep the current key unchanged until a comprehensive offline migrator is
available.

RECOVERY PREPARATION (SAFE TO RUN SEPARATELY)

  1. Verify the current audit chain:
       npm run audit:verify

  2. Create one encrypted database + uploads + audit-head archive:
       npm run db:backup -- --out <secure-directory>

     Use the .cvbak path printed by that command. Do not substitute a plaintext
     mysqldump or uploads zip.

  3. Authenticate and fully inspect the archive without applying it:
       npm run db:restore -- --file <printed-path.cvbak>

  4. Copy the verified .cvbak off this machine. Store the CURRENT key separately
     from the archive. That current key is required to restore it.

A future supported rotation must run with the server stopped, stage and verify
all database rows and encrypted files, rebuild and sign the complete audit chain,
regenerate allowlist hashes from explicitly supplied addresses, invalidate
sessions and outstanding codes, update both audit heads and configuration as one
controlled cutover, and restore the entire pre-rotation .cvbak on any failure.
`;

const REFUSAL = `
REFUSING TO ROTATE THE ENCRYPTION KEY

No configuration was loaded and no database row or file was changed.

This release does not have an all-or-nothing migrator for every value derived
from ENCRYPTION_KEY. A partial rotation can make data, audit history, logins, and
backups unusable.

Run "npm run key:rotate -- --help" for the encrypted .cvbak recovery workflow.
Keep the current ENCRYPTION_KEY unchanged.
`;

/**
 * Pure CLI entry point, exported so its refusal behaviour can be unit-tested
 * without spawning the old mutation path.
 */
function main(argv = process.argv.slice(2), io = process) {
  if (argv.includes('--help') || argv.includes('-h')) {
    io.stdout.write(HELP);
    return 0;
  }

  // Deliberately do not parse or interpolate argv. It may contain a legacy
  // --new-key secret, and even an error message must not echo that value.
  io.stderr.write(REFUSAL);
  return REFUSED_EXIT;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = Object.freeze({
  HELP,
  REFUSED_EXIT,
  main,
});
