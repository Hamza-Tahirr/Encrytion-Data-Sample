/**
 * scripts/db-backup.js
 * ---------------------------------------------------------------------------
 *   npm run db:backup                        -> backups/cv-backup-<stamp>.cvbak
 *   npm run db:backup -- --out <path>        -> write it somewhere else
 *   npm run db:backup -- --help
 *
 * ONE sealed archive holding everything needed to bring this application back:
 * the DATABASE and the encrypted CV FILES on disk.
 *
 * WHY BOTH IN ONE FILE, rather than a dump today and a copy of uploads/ whenever
 * someone remembers. Neither half is usable alone. The resumes table stores a
 * `stored_filename` and nothing else about the bytes, so a database restored
 * without the uploads folder gives you rows describing files that do not exist.
 * The uploads folder restored without the database gives you correctly encrypted
 * blobs with no record of who sent them, when, or under what original name -
 * every one of those facts lives in an encrypted column, not in the file. Backing
 * up one and not the other is the most common way a "we have backups" claim turns
 * out to be false, so this script refuses to make that mistake possible: there is
 * one artefact, and it either contains both or it was never written.
 *
 * ===========================================================================
 *  THE CONTAINER FORMAT
 * ===========================================================================
 * tar and zip are not available - no new dependencies - so the archive uses a
 * deliberately small format of its own. Reading it back needs nothing but
 * node:zlib and this description.
 *
 * Working from the outside in, a .cvbak file is:
 *
 *   encryptBackup(keys, gzip(container))
 *
 *      i.e.  [ 6 bytes "CVBAK\x01" ][ 16 byte IV ][ AES-256-CBC ciphertext ]
 *            [ 32 byte HMAC-SHA256 ]                       - see src/crypto.js
 *
 * and the `container` inside is a flat sequence of length-prefixed frames:
 *
 *      [ 4-byte big-endian length ][ manifest JSON, UTF-8 ]   <- always frame 0
 *      [ 4-byte big-endian length ][ entry 0 bytes         ]
 *      [ 4-byte big-endian length ][ entry 1 bytes         ]
 *      ...
 *
 * READING IT BACK, in full:
 *
 *   1. decryptBackup(keys, fileBytes)   - verifies the HMAC before decrypting
 *   2. zlib.gunzipSync(...)
 *   3. read a 4-byte big-endian length, then that many bytes: the manifest JSON
 *   4. repeat for manifest.entry_count frames; frame i is manifest.entries[i]
 *
 * DESIGN NOTES, because each of these was a choice:
 *
 *   * BIG-ENDIAN, even though every machine this will run on is little-endian.
 *     A container format that silently depends on the byte order of the machine
 *     that wrote it is a format that fails exactly once, years later, on the
 *     replacement hardware. Big-endian ("network order") is the convention for
 *     wire and file formats precisely so the question never arises.
 *
 *   * 4 BYTES, UNSIGNED, so one frame may be up to 4 GiB - 1. MAX_UPLOAD_MB caps
 *     a CV at single-digit megabytes and the dump is text, so this is not a live
 *     constraint; it is stated because a format with an undocumented ceiling is a
 *     trap. A larger entry throws when the archive is built rather than writing a
 *     truncated length and producing an archive that cannot be read.
 *
 *   * THE NAMES LIVE IN THE MANIFEST, NOT IN THE FRAMES. The frames are pure
 *     payload, so a reader has the complete index - every name and every length -
 *     before it touches a single byte of content, and can sanity-check the whole
 *     archive up front. The cost is a coupling worth naming: the manifest and the
 *     frames must stay in step. The invariant a reader must check is
 *     `frames == manifest.entries.length + 1`, and this script asserts it before
 *     sealing.
 *
 *   * ENTRY NAMES ARE RELATIVE AND USE FORWARD SLASHES ("uploads/x.pdf"), so an
 *     archive written on Windows restores on Linux. A restore tool must treat
 *     those names as untrusted and reject anything containing ".." or an
 *     absolute prefix before joining them to a directory - that is the "zip slip"
 *     path traversal, and it has bitten most archive extractors ever written.
 *
 *   * manifest.format IS THE VERSION MARKER. A future layout changes that string,
 *     and a reader can branch on it rather than guessing - the same reasoning as
 *     FORMAT_VERSION in src/crypto.js.
 *
 * ===========================================================================
 *  WHY GZIP FIRST AND SEAL SECOND
 * ===========================================================================
 * The order is not interchangeable. Ciphertext is indistinguishable from random
 * bytes, and random bytes do not compress - gzip after sealing would spend the
 * CPU and hand back a file very slightly LARGER than it started. Compress, then
 * encrypt, is the only ordering that does anything.
 *
 * Being honest about what that costs: compressing before encrypting means the
 * ciphertext LENGTH tells an observer something about the plaintext, which is the
 * mechanism behind the CRIME and BREACH attacks on TLS. Those attacks need an
 * adversary who can inject chosen data into the stream and watch the resulting
 * length, thousands of times over. A backup archive is written once, offline, by
 * an operator, from data an attacker cannot choose - none of the preconditions
 * hold. The trade-off is accepted deliberately, not overlooked.
 *
 * ===========================================================================
 *  WHY SEAL IT AT ALL, WHEN THE CONTENTS ARE ALREADY ENCRYPTED
 * ===========================================================================
 * Every CV in uploads/ is already individually encrypted, and every personal
 * field in the dump is already ciphertext. So the outer seal is not what protects
 * the candidates' data - that protection is already there and does not depend on
 * this script.
 *
 * What the seal protects is the METADATA, which is not otherwise protected at all
 * and is more revealing than people expect:
 *
 *   * the manifest lists every filename and its exact byte length
 *   * the dump exposes row counts, timestamps, blind indexes and MACs in the
 *     clear - a blind index leaks EQUALITY, so an unsealed dump would let anyone
 *     see which rows belong to the same person, and correlate that against the
 *     audit log's plaintext event_type and occurred_at columns
 *   * file sizes plus upload timestamps are a usable fingerprint on their own
 *
 * Sealing the container closes all of that in one step, using the BACKUP sub-key
 * - deliberately NOT the field-encryption sub-key, which this project hands to
 * MySQL so a DBA can run AES_DECRYPT. Everyone ever given the MySQL key can read
 * a row; nobody gets a readable archive from it. See the note at the top of
 * src/crypto.js.
 */

'use strict';

const { execFile } = require('node:child_process');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const zlib = require('node:zlib');

const mysql = require('mysql2/promise');
const backupFormat = require('./lib/backup-format');

const execFileAsync = promisify(execFile);

/* The project's own modules are loaded inside a try/catch rather than at the
 * usual top level, and the reason is requirement-driven: src/config.js throws
 * when ENCRYPTION_KEY is missing, and an uncaught module-load error would print a
 * stack trace instead of an explanation. Recording the failure here lets --help
 * still work with a broken .env - which is precisely when somebody needs to read
 * it - and lets refuse() below translate the error into instructions. */
let config = null;
let cryptoModule = null;
let auditModule = null;
let startupError = null;
try {
  config = require('../src/config');
  cryptoModule = require('../src/crypto');
  /* Loaded for HEAD_FILE and readHeadFile(). Taking the path from the module that
   * OWNS that file, rather than rebuilding logs/audit-head.json here, means the
   * backup cannot quietly stop including it if audit.js ever moves it. Requiring
   * audit.js pulls in src/db.js and so creates the connection pool, but mysql2
   * pools connect lazily, so no socket is opened and the process still exits on
   * its own. */
  auditModule = require('../src/audit');
} catch (err) {
  startupError = err;
}

/* The version of the code that wrote the archive, recorded in the manifest.
 * Whoever restores it three years from now needs to know which schema and which
 * container format they are looking at, and guessing from the file date is not an
 * answer. */
const pkg = require('../package.json');

/* ===========================================================================
 * OUTPUT HELPERS
 * ======================================================================== */

/* ANSI colours, skipped when the output is redirected. A backup run is exactly
 * the sort of thing that gets piped into a log file by a scheduled task, and
 * escape codes in a log file are noise. */
const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);
const cyan = (s) => (tty ? `\x1b[36m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);

function heading(text) {
  console.log(`\n${bold(cyan(text))}`);
  console.log(dim('-'.repeat(Math.min(text.length, 78))));
}

/** Same formatter as show-data.js, so sizes read the same across the tooling. */
function bytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(2)} MB`;
}

/**
 * Stop, say what is wrong, and say what to do about it.
 *
 * Every exit path in this script goes through here rather than throwing, because
 * a failed backup is the one failure an operator must not be able to misread. The
 * hints are the important half.
 */
function refuse(message, hints = []) {
  console.error(`\n  ${red('REFUSING TO RUN')}  ${message}\n`);
  for (const hint of hints) console.error(`  - ${hint}`);
  console.error('');
  process.exit(1);
}

/* ===========================================================================
 * CLI
 * ======================================================================== */

const HELP = `
${bold('Encrypted backup of the database and the uploaded CVs')}

  npm run db:backup                     seal everything into backups/
  npm run db:backup -- --out <path>     write it somewhere else
                                        (an existing directory is fine - the
                                         generated filename is used inside it)
  npm run db:backup -- --help           this text

WHAT GOES IN
  the four tables      candidates, resumes, audit_log, audit_chain_head
  every uploaded file  ${'from the uploads directory (already encrypted individually)'}
  the audit chain head logs/audit-head.json, without which a restored log
                       cannot be checked for tail truncation

The archive is gzipped and then sealed with AES-256-CBC + HMAC-SHA256 using the
BACKUP sub-key derived from ENCRYPTION_KEY. ${bold('It is unreadable without that key')},
so back the key up somewhere else - see the reminder printed after a run.

Open one again with:  npm run db:restore   (or src/crypto.js decryptBackup)
`;

/**
 * Parse the command line.
 *
 * Unknown flags are a hard error, not something to ignore. A typo like --output
 * would otherwise be skipped in silence, the archive would go to the default
 * location, and the operator would believe it went where they asked - and would
 * find out otherwise on the day they needed it.
 */
function parseArgs(argv) {
  const options = { out: null, help: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];

    if (arg === '--help' || arg === '-h') {
      options.help = true;
      continue;
    }

    if (arg === '--out' || arg === '-o') {
      options.out = argv[i + 1];
      i += 1;
      if (!options.out || options.out.startsWith('-')) {
        refuse('--out needs a path after it.', [
          'npm run db:backup -- --out D:\\safe-place\\cv-backup.cvbak',
        ]);
      }
      continue;
    }

    // --out=<path>, which is how people habitually write long options.
    if (arg.startsWith('--out=')) {
      options.out = arg.slice('--out='.length);
      if (options.out === '') refuse('--out= was given an empty path.');
      continue;
    }

    refuse(`Unrecognised option "${arg}".`, ['Valid options: --out <path>, --help']);
  }

  return options;
}

/**
 * The generated filename: cv-backup-<YYYY-MM-DD_HHmmss>.cvbak
 *
 * LOCAL time, and sortable. Local because the operator matching a file against
 * "the run at half four yesterday" is reading a wall clock, and a UTC filename
 * would be an hour out for half the year and quietly confusing. The manifest
 * records the unambiguous UTC form as well, so nothing depends on reading the
 * offset out of a filename.
 *
 * Seconds are included so two runs a minute apart cannot collide.
 */
function generatedFilename(date) {
  const p = (n) => String(n).padStart(2, '0');
  const stamp =
    `${date.getFullYear()}-${p(date.getMonth() + 1)}-${p(date.getDate())}_` +
    `${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
  return `cv-backup-${stamp}.cvbak`;
}

/* ===========================================================================
 * THE CONTAINER
 * ======================================================================== */

const CONTAINER_FORMAT = backupFormat.CONTAINER_FORMAT;

/* ===========================================================================
 * THE DATABASE DUMP - PREFERRED PATH: mysqldump
 * ======================================================================== */

/* Where a Windows MySQL install usually puts its client tools. Checked in order
 * after PATH, because a machine can easily have the server installed without the
 * bin directory on PATH - that is the default for the MSI installer. */
const WINDOWS_MYSQLDUMP_PATHS = [
  'C:/Program Files/MySQL/MySQL Server 8.0/bin/mysqldump.exe',
  'C:/Program Files/MySQL/MySQL Server 8.4/bin/mysqldump.exe',
  'C:/Program Files/MySQL/MySQL Server 9.0/bin/mysqldump.exe',
  'C:/Program Files/MySQL/MySQL Workbench 8.0 CE/mysqldump.exe',
  'C:/Program Files (x86)/MySQL/MySQL Server 8.0/bin/mysqldump.exe',
];

/**
 * Find a usable mysqldump, or return null.
 *
 * "Usable" means it runs and reports a version - not merely that a file of that
 * name exists. A path check alone passes for a partial install, a stub, or a
 * binary the current user cannot execute, and the failure then surfaces in the
 * middle of the dump instead of during the two seconds we had to choose a
 * strategy. Running --version is the cheapest honest test.
 */
async function findMysqldump() {
  const candidates = ['mysqldump', ...WINDOWS_MYSQLDUMP_PATHS];

  for (const candidate of candidates) {
    try {
      const { stdout } = await execFileAsync(candidate, ['--version'], {
        windowsHide: true,
        timeout: 15_000,
      });
      const version = String(stdout).trim().split('\n')[0];
      return { command: candidate, version };
    } catch {
      /* ENOENT for a path that does not exist, EACCES for one we cannot run,
       * a non-zero exit for anything else. All mean "try the next candidate",
       * and none of them is worth reporting - the report says which path was
       * actually used, which is the fact that matters. */
    }
  }

  return null;
}

/**
 * Escape a value for a MySQL option file.
 *
 * Two traps live in this one line, and both silently produce a WRONG password
 * rather than an error:
 *
 *   * "#" starts a comment in an option file. An unquoted password of "p#ss"
 *     would be read as "p", and the dump would fail with access denied while the
 *     password in .env is perfectly correct.
 *   * inside a quoted value, backslash is an escape character (\s is a space,
 *     \t a tab), so a password containing a backslash must have it doubled or it
 *     turns into something else entirely.
 *
 * Quoting and escaping both characters makes any password work verbatim.
 */
function optionFileValue(raw) {
  return `"${String(raw).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * Dump with the real mysqldump binary.
 *
 * ===========================================================================
 *  THE PASSWORD MUST NOT GO IN argv
 * ===========================================================================
 * mysqldump accepts -p<password> on the command line, and that is the single
 * worst way to pass it. A process's arguments are readable by every other user on
 * the machine - `wmic process get CommandLine`, Task Manager's command-line
 * column, Process Explorer, `ps -ef` on Unix. On a domain-joined workstation that
 * means anyone with an interactive session, plus any monitoring agent, plus
 * anything that snapshots process lists for telemetry. The window is small but
 * the exposure is total: the database password in cleartext to an unprivileged
 * observer. mysqldump itself prints a warning about it, which people learn to
 * silence rather than heed.
 *
 * MYSQL_PWD WAS ALSO REJECTED, and it is worth saying why, because it is the
 * usual "secure" suggestion. It is better than argv - environment blocks are not
 * world-readable on modern Windows or Linux - but it is not good:
 *
 *   * the value is INHERITED by every child process mysqldump spawns, so it
 *     travels further than intended;
 *   * a privileged process, and anything running as the same user, can read
 *     another process's environment (/proc/<pid>/environ, or ReadProcessMemory
 *     on the PEB) - so it protects against other users, not against a local
 *     compromise of this account;
 *   * MySQL's own documentation calls it insecure and says so explicitly.
 *
 * WHAT WE DO INSTEAD: write a temporary option file containing [client] with the
 * credentials, hand mysqldump --defaults-extra-file=<path>, and delete the file
 * in a finally block. The secret then exists in exactly one place, on disk, for
 * the duration of one dump, in a directory only this user can open - and never in
 * a process list, never in an environment block, never in a shell history.
 *
 * TWO DETAILS THAT ARE EASY TO GET WRONG:
 *
 *   * --defaults-extra-file MUST BE THE FIRST ARGUMENT. MySQL's client library
 *     processes the defaults options before anything else on the command line and
 *     rejects them anywhere but first. Put it second and you get
 *     "unknown variable", which reads like a typo rather than an ordering rule.
 *   * The file is created inside a fresh 0700 directory from mkdtemp rather than
 *     as a predictable name in the shared temp directory. On Unix that closes a
 *     symlink race - an attacker who pre-creates /tmp/cvbak.cnf as a link to a
 *     file they can read would otherwise receive the password. On Windows the
 *     per-user %TEMP% already carries a restrictive ACL and file modes are
 *     largely advisory, so there the private directory buys tidiness rather than
 *     protection. Both are cheap; state which is which rather than implying the
 *     mode does work it does not do.
 */
async function dumpWithMysqldump(command) {
  const tempDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'cvbak-'));
  const optionFile = path.join(tempDir, 'client.cnf');
  let operationError = null;

  try {
    await fsp.writeFile(
      optionFile,
      '# Temporary. Written by npm run db:backup, deleted immediately afterwards.\n' +
        '[client]\n' +
        `user=${optionFileValue(config.db.user)}\n` +
        `password=${optionFileValue(config.db.password)}\n` +
        `host=${optionFileValue(config.db.host)}\n` +
        `port=${config.db.port}\n`,
      /* 0600 - owner read/write only. Honoured on Unix; on Windows the mode is
       * mostly ignored, which is why the containing directory matters more. */
      { encoding: 'utf8', mode: 0o600 }
    );

    /* --single-transaction  a consistent snapshot without locking the tables, so
     *                      the web app keeps serving while the dump runs. It
     *                      also implies --lock-tables=false, so no LOCK TABLES
     *                      privilege is needed.
     * --hex-blob           VARBINARY and BINARY columns written as 0x... literals
     *                      instead of quoted byte strings. This is essential, not
     *                      cosmetic: every encrypted field and every IV in this
     *                      schema is binary, and a quoted blob passed through a
     *                      client with a different charset can be mangled. Hex
     *                      survives any transport.
     * --complete-insert    names every column in every INSERT. This makes the
     *                      archive independent of physical column order, which
     *                      can differ between a migrated database and a fresh
     *                      install even when their logical schemas are identical.
     * --no-tablespaces     avoids needing the global PROCESS privilege, which the
     *                      restricted cv_app account does not have.
     * --set-gtid-purged=OFF  keeps GTID state out of the dump. With GTIDs enabled
     *                      the default emits SET @@GLOBAL.GTID_PURGED, which
     *                      makes the dump unrestorable into a normal server.
     * --skip-triggers      keep the dump executable through mysql2. Triggers and
     * --skip-routines      routines are recreated from db/*.sql. mysqldump wraps
     *                      their bodies in DELIMITER commands, which are client
     *                      directives rather than SQL and cannot be sent to the
     *                      server by db-restore.js.
     *
     * The database is named WITHOUT --databases, deliberately: that omits
     * CREATE DATABASE and USE, so the dump can be restored into a database of any
     * name. --databases would hard-code cv_collector into the archive and make
     * restoring into a staging copy a manual edit. */
    const baseArgs = [
      `--defaults-extra-file=${optionFile}`, // MUST stay first - see above
      '--single-transaction',
      '--hex-blob',
      '--complete-insert',
      '--default-character-set=utf8mb4',
      '--no-tablespaces',
      '--set-gtid-purged=OFF',
      '--skip-triggers',
      '--skip-routines',
    ];

    const run = async (args) =>
      execFileAsync(
        command,
        [...args, config.db.database, ...DUMP_TABLES.map((table) => table.name)],
        {
        /* 'buffer', not a string. The dump is mostly ASCII but must be treated as
         * bytes: decoding to a JavaScript string and re-encoding is a needless
         * round trip through UTF-8 validation on data that has to survive
         * verbatim. Passing it straight into the container keeps it exact. */
        encoding: 'buffer',
        /* execFile buffers the whole dump in memory. 512 MB is far beyond this
         * project's scale and the default 1 MB would truncate even a modest dump
         * - a truncated dump that reports success is the worst possible outcome
         * here, so the limit is raised well past any plausible size rather than
         * tuned. */
        maxBuffer: 512 * 1024 * 1024,
        windowsHide: true,
          timeout: 10 * 60 * 1000,
        }
      );

    const result = await run(baseArgs);

    const warnings = String(result.stderr || '').trim();

    return {
      sql: result.stdout,
      method: 'mysqldump',
      routines: false,
      triggers: false,
      warnings,
    };
  } catch (err) {
    operationError = err;
    throw err;
  } finally {
    /* ALWAYS, including after a failure or a timeout. This file holds the
     * database password in cleartext; leaving one behind in the temp directory
     * because the dump threw would turn a transient error into a lasting
     * disclosure. rm -r removes the file and the directory in one call. A cleanup
     * failure is never silent: on a successful dump it fails the backup, and on
     * an already-failed dump it is attached to that original error. */
    try {
      await fsp.rm(tempDir, { recursive: true, force: true });
    } catch (cleanupError) {
      const warning =
        `Temporary MySQL credentials could not be removed from ${tempDir}: ` +
        cleanupError.message;
      if (operationError) {
        operationError.message += `\n${warning}`;
        operationError.credentialCleanupFailed = true;
      } else {
        const failure = new Error(warning);
        failure.code = 'ERR_CREDENTIAL_CLEANUP';
        throw failure;
      }
    }
  }
}

/* ===========================================================================
 * THE DATABASE DUMP - FALLBACK PATH: generate it here
 * ======================================================================== */

/* Dumped in this order, and the order is load-bearing: resumes has a foreign key
 * to candidates, so candidates must be created and populated first. */
const DUMP_TABLES = [
  { name: 'candidates', orderBy: 'id' },
  { name: 'resumes', orderBy: 'id' },
  { name: 'audit_log', orderBy: 'seq' },
  { name: 'audit_chain_head', orderBy: 'id' },
];

/**
 * Turn one column value into a SQL literal.
 *
 * THE BINARY CASE IS THE WHOLE REASON THIS FUNCTION EXISTS. Nearly every
 * interesting column in this schema is VARBINARY or BINARY - each encrypted field
 * and each IV - and mysql2 hands those back as Buffers. Writing them as a quoted
 * string would run arbitrary bytes through the connection's character set on the
 * way back in, and any byte sequence that is not valid UTF-8 would be replaced or
 * rejected. The row would restore looking plausible and would never decrypt
 * again, because a single altered byte breaks both the AES block chain and the
 * row MAC. A hex literal, X'..', has no character set and no escaping: MySQL
 * reads it as exactly those bytes. This is the same reason mysqldump is invoked
 * with --hex-blob above.
 *
 * X'' is valid and means an empty binary string, so a zero-length ciphertext
 * needs no special case.
 *
 * Text goes through mysql2's own escaper rather than a hand-rolled one. It
 * handles quotes, backslashes, NUL and Ctrl-Z the way MySQL expects, and this is
 * not the place to reimplement that from memory. (It assumes the default
 * sql_mode - a server running with NO_BACKSLASH_ESCAPES would need different
 * quoting, which is worth knowing but is not this project's configuration.)
 */
function sqlLiteral(value) {
  if (value === null || value === undefined) return 'NULL';
  if (Buffer.isBuffer(value)) return `X'${value.toString('hex')}'`;
  if (typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (typeof value === 'boolean') return value ? '1' : '0';
  return mysql.escape(String(value));
}

function validHexMac(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

function macMatches(expected, actual) {
  return validHexMac(expected) && validHexMac(actual) &&
    cryptoModule.macMatches(expected.toLowerCase(), actual.toLowerCase());
}

function candidateRowMac(keys, row) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    row.email_blind_index,
    row.first_name_iv, row.first_name_ct,
    row.last_name_iv, row.last_name_ct,
    row.email_iv, row.email_ct,
  ]);
}

function resumeRowMac(keys, row) {
  return cryptoModule.computeRowMac(keys, [
    'resume',
    String(row.candidate_id),
    row.stored_filename,
    row.original_filename_iv, row.original_filename_ct,
    row.content_fingerprint,
    row.file_mac,
    String(row.file_size_bytes),
  ]);
}

/*
 * These are every column mysqldump / SELECT * can put into the two mutable data
 * tables. Comparing only row counts and row MACs is insufficient: primary keys,
 * timestamps, MIME metadata and encrypted_size_bytes are deliberately not all
 * covered by the application MACs. An administrator could change one of those
 * during the dump without changing either the row count or audit head.
 */
const CANDIDATE_STATE_COLUMNS = [
  'id',
  'first_name_ct', 'first_name_iv',
  'last_name_ct', 'last_name_iv',
  'email_ct', 'email_iv',
  'email_blind_index', 'row_mac',
  'created_at', 'updated_at',
];
const RESUME_STATE_COLUMNS = [
  'id', 'candidate_id',
  'original_filename_ct', 'original_filename_iv',
  'stored_filename', 'file_extension', 'mime_type',
  'file_size_bytes', 'encrypted_size_bytes',
  'content_fingerprint', 'file_mac', 'row_mac',
  'uploaded_at',
];

function stateValueMatches(left, right) {
  if (Buffer.isBuffer(left) || Buffer.isBuffer(right)) {
    return Buffer.isBuffer(left) && Buffer.isBuffer(right) && left.equals(right);
  }
  return Object.is(left, right);
}

function stateRowsMatch(before, after, columns) {
  if (before.length !== after.length) return false;
  return before.every((row, index) => {
    const other = after[index];
    return other && columns.every((column) => stateValueMatches(row[column], other[column]));
  });
}

/**
 * Read the external audit head without collapsing corruption and absence into
 * the same result. A malformed integrity anchor is a failed backup, not a
 * warning: archiving it would make a later restore publish a head it cannot
 * trust.
 */
async function readExternalHeadStrict(keys) {
  let bytes_;
  try {
    bytes_ = await fsp.readFile(auditModule.HEAD_FILE);
  } catch (err) {
    if (err.code === 'ENOENT') return { bytes: null, head: null };
    throw new Error(`Could not read ${auditModule.HEAD_FILE}: ${err.message}`);
  }

  let head;
  try {
    head = JSON.parse(bytes_.toString('utf8'));
  } catch (err) {
    throw new Error(`The audit head file is not valid JSON: ${err.message}`);
  }

  if (
    !head ||
    !Number.isSafeInteger(head.seq) ||
    head.seq < 0 ||
    !validHexMac(head.entry_hash) ||
    !validHexMac(head.head_mac)
  ) {
    throw new Error(
      'The audit head file has an invalid seq, entry_hash or head_mac. ' +
        'Refusing to preserve an unusable integrity anchor.'
    );
  }
  const expected = cryptoModule.signAuditHead(keys, head.seq, head.entry_hash);
  if (!macMatches(head.head_mac, expected)) {
    throw new Error(
      'The audit head file signature does not verify. It was changed, is corrupt, ' +
        'or belongs to another ENCRYPTION_KEY.'
    );
  }
  return { bytes: bytes_, head };
}

/**
 * Verify the rows whose bytes are about to be archived, and return the exact
 * resume inventory needed to authenticate the files after the dump. The
 * connection uses dateStrings:true, so audit timestamps are hashed exactly as
 * MySQL stores them rather than through a timezone round trip.
 */
async function inspectDatabaseState(conn, keys, externalHead) {
  const [candidateRows] = await conn.query(
    `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
            email_ct, email_iv, email_blind_index, row_mac, created_at, updated_at
       FROM candidates
      ORDER BY id`
  );
  for (const row of candidateRows) {
    if (!macMatches(row.row_mac, candidateRowMac(keys, row))) {
      throw new Error(
        `Candidate row ${row.id} does not pass its MAC. Refusing to certify a tampered row in a backup.`
      );
    }
  }

  const [resumeRows] = await conn.query(
    `SELECT id, candidate_id, original_filename_ct, original_filename_iv,
            stored_filename, file_extension, mime_type, file_size_bytes,
            encrypted_size_bytes, content_fingerprint, file_mac, row_mac,
            uploaded_at
       FROM resumes
      ORDER BY id`
  );
  for (const row of resumeRows) {
    if (
      typeof row.stored_filename !== 'string' ||
      row.stored_filename === '' ||
      row.stored_filename.includes('/') ||
      !backupFormat.entryNameIsSafe(
        `${backupFormat.UPLOADS_PREFIX}${row.stored_filename}`
      )
    ) {
      throw new Error(`Resume row ${row.id} has an unsafe stored_filename.`);
    }
    if (!macMatches(row.row_mac, resumeRowMac(keys, row))) {
      throw new Error(
        `Resume row ${row.id} does not pass its MAC. Its file mapping cannot be trusted.`
      );
    }
  }

  const [auditRows] = await conn.query(
    `SELECT seq, occurred_at, event_type, outcome,
            actor_ct, actor_iv, actor_blind_index, session_id,
            ip_ct, ip_iv, user_agent_ct, user_agent_iv,
            detail_ct, detail_iv, row_mac, prev_hash, entry_hash
       FROM audit_log
      ORDER BY seq ASC`
  );

  let expectedSeq = 1;
  let previousHash = cryptoModule.AUDIT_GENESIS_HASH;
  for (const row_ of auditRows) {
    const seq = Number(row_.seq);
    if (!Number.isSafeInteger(seq) || seq !== expectedSeq) {
      throw new Error(`The audit sequence is not contiguous at seq ${row_.seq}.`);
    }
    const canonical = {
      seq,
      occurredAt: String(row_.occurred_at),
      eventType: row_.event_type,
      outcome: row_.outcome,
      actorCt: row_.actor_ct,
      actorIv: row_.actor_iv,
      actorBlindIndex: row_.actor_blind_index,
      sessionId: row_.session_id,
      ipCt: row_.ip_ct,
      ipIv: row_.ip_iv,
      userAgentCt: row_.user_agent_ct,
      userAgentIv: row_.user_agent_iv,
      detailCt: row_.detail_ct,
      detailIv: row_.detail_iv,
    };
    const parts = auditModule.canonicalParts(canonical);
    if (!macMatches(row_.row_mac, cryptoModule.computeRowMac(keys, parts))) {
      throw new Error(`Audit row ${seq} does not pass its row MAC.`);
    }
    if (row_.prev_hash !== previousHash) {
      throw new Error(`The audit chain link is broken at seq ${seq}.`);
    }
    if (!macMatches(row_.entry_hash, cryptoModule.auditEntryHash(keys, row_.prev_hash, parts))) {
      throw new Error(`Audit row ${seq} does not pass its entry hash.`);
    }
    previousHash = row_.entry_hash;
    expectedSeq += 1;
  }

  const [headRows] = await conn.query(
    'SELECT last_seq, last_entry_hash, head_mac FROM audit_chain_head WHERE id = 1'
  );
  const dbHead = headRows[0];
  if (!dbHead) throw new Error('audit_chain_head has no id=1 row.');

  const actualSeq = auditRows.length ? Number(auditRows[auditRows.length - 1].seq) : 0;
  const actualHash = auditRows.length
    ? auditRows[auditRows.length - 1].entry_hash
    : cryptoModule.AUDIT_GENESIS_HASH;
  if (Number(dbHead.last_seq) !== actualSeq || dbHead.last_entry_hash !== actualHash) {
    throw new Error(
      `The database audit head (${dbHead.last_seq}) disagrees with the verified chain (${actualSeq}).`
    );
  }

  const genesis =
    actualSeq === 0 &&
    actualHash === cryptoModule.AUDIT_GENESIS_HASH &&
    (dbHead.head_mac === '' || dbHead.head_mac === null);
  if (
    !genesis &&
    !macMatches(
      dbHead.head_mac,
      cryptoModule.signAuditHead(keys, Number(dbHead.last_seq), dbHead.last_entry_hash)
    )
  ) {
    throw new Error('The database audit head signature does not verify.');
  }

  if (actualSeq === 0) {
    if (externalHead !== null) {
      throw new Error('The external audit head exists but the database audit log is empty.');
    }
  } else {
    if (!externalHead) {
      throw new Error(
        'The audit log has entries but logs/audit-head.json is missing. ' +
          'Tail truncation cannot be protected in this backup.'
      );
    }
    if (externalHead.seq !== actualSeq || externalHead.entry_hash !== actualHash) {
      throw new Error(
        `The external audit head (${externalHead.seq}) and database head (${actualSeq}) differ. ` +
          'An append may be in progress; wait a moment and run the backup again.'
      );
    }
  }

  return {
    counts: {
      candidates: candidateRows.length,
      resumes: resumeRows.length,
      audit_log: auditRows.length,
      audit_chain_head: 1,
    },
    candidates: candidateRows,
    resumes: resumeRows,
    head: { seq: actualSeq, entryHash: actualHash },
  };
}

function sameDatabaseState(before, after) {
  if (before.head.seq !== after.head.seq || before.head.entryHash !== after.head.entryHash) {
    return false;
  }
  for (const table of backupFormat.TABLES) {
    if (before.counts[table] !== after.counts[table]) return false;
  }
  return (
    stateRowsMatch(before.candidates, after.candidates, CANDIDATE_STATE_COLUMNS) &&
    stateRowsMatch(before.resumes, after.resumes, RESUME_STATE_COLUMNS)
  );
}

/**
 * Generate the dump in Node, for when mysqldump cannot be found.
 *
 * This path is not a poor relation. It needs nothing but SELECT on the four
 * tables, so it is the path that WORKS for the restricted cv_app account, and it
 * cannot be defeated by a missing PATH entry on a machine you did not set up.
 *
 * WHAT IT DELIBERATELY DOES NOT REPRODUCE, stated plainly so a restore is never a
 * surprise:
 *
 *   * the view v_candidate_submissions and the stored procedures from
 *     db/04_decrypt_helpers.sql. Both are pure code, contain no data, and are
 *     recreated by running npm run db:setup before restoring. A dump that
 *     silently omitted DATA would be a defect; omitting definitions that are
 *     already in version control is a choice, and it is recorded in the manifest.
 *   * users, grants and anything outside this database.
 *
 * Rows are ordered by primary key, which makes two dumps of unchanged data
 * byte-identical - so a diff between two archives shows real change rather than
 * row-order noise.
 */
async function dumpWithNode(conn) {
  await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
  await conn.query('START TRANSACTION WITH CONSISTENT SNAPSHOT');
  let transactionOpen = true;

  try {
  const counts = {};
  const lines = [];

  lines.push('-- ---------------------------------------------------------------');
  lines.push('--  CV Collector database dump');
  lines.push('--');
  lines.push('--  Generated by scripts/db-backup.js IN NODE, because no mysqldump');
  lines.push('--  binary could be found on this machine.');
  lines.push(`--  Written: ${new Date().toISOString()}`);
  lines.push(`--  Source : ${config.db.database} at ${config.db.host}:${config.db.port}`);
  lines.push('--');
  lines.push('--  Contains table definitions and every row of candidates, resumes,');
  lines.push('--  audit_log and audit_chain_head. It does NOT contain the view');
  lines.push('--  v_candidate_submissions, the stored procedures from');
  lines.push('--  db/04_decrypt_helpers.sql, or any user or grant. Run');
  lines.push('--  npm run db:setup first to recreate those, then apply this file.');
  lines.push('--');
  lines.push('--  Binary columns are hex literals, X\'..\', so no character set can');
  lines.push('--  alter a single byte of ciphertext on the way back in.');
  lines.push('-- ---------------------------------------------------------------');
  lines.push('');

  /* utf8mb4 so the non-encrypted text columns restore intact. */
  lines.push('SET NAMES utf8mb4;');
  /* NO_AUTO_VALUE_ON_ZERO preserves an id of 0 in an AUTO_INCREMENT column, which
   * would otherwise be replaced by a fresh number on insert. mysqldump sets this
   * for the same reason. */
  lines.push("SET @OLD_SQL_MODE = @@SQL_MODE, SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';");
  /* The DROP TABLEs below cannot run in order otherwise: resumes holds a foreign
   * key to candidates, so dropping candidates first is refused, and there is no
   * ordering that satisfies both a drop and a create pass. Turning the checks off
   * for the duration of the restore is what mysqldump does too. */
  lines.push('SET @OLD_FOREIGN_KEY_CHECKS = @@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS = 0;');
  lines.push('');

  for (const table of DUMP_TABLES) {
    const [[created]] = await conn.query(`SHOW CREATE TABLE \`${table.name}\``);
    /* SHOW CREATE TABLE returns the definition MySQL will actually accept back,
     * including every index, charset and constraint. Reconstructing it from
     * information_schema by hand is how dumps end up quietly missing a UNIQUE key
     * - and in this schema that would be the unique blind index that stops
     * duplicate candidates. */
    const definition = created['Create Table'];

    const rows = await conn
      .query(`SELECT * FROM \`${table.name}\` ORDER BY \`${table.orderBy}\``)
      .then(([r]) => r);

    counts[table.name] = rows.length;

    lines.push('-- ---------------------------------------------------------------');
    lines.push(`--  ${table.name}  (${rows.length} row${rows.length === 1 ? '' : 's'})`);
    lines.push('-- ---------------------------------------------------------------');
    lines.push(`DROP TABLE IF EXISTS \`${table.name}\`;`);
    lines.push(`${definition};`);
    lines.push('');

    if (rows.length > 0) {
      const columns = Object.keys(rows[0]);
      const columnList = columns.map((c) => `\`${c}\``).join(', ');

      /* One INSERT per row rather than one multi-row INSERT per table. Slower to
       * restore and more verbose, and both costs are close to free here: gzip
       * collapses the repeated prefix to almost nothing, and the tables hold
       * hundreds of rows, not millions. What it buys is that a restore failure
       * names the exact row that failed and stops there, instead of rejecting a
       * batch of five hundred and leaving you to work out which one was at
       * fault. For a recovery tool that is the better trade. */
      for (const row of rows) {
        const values = columns.map((c) => sqlLiteral(row[c])).join(', ');
        lines.push(`INSERT INTO \`${table.name}\` (${columnList}) VALUES (${values});`);
      }
      lines.push('');
    }
  }

  lines.push('SET FOREIGN_KEY_CHECKS = @OLD_FOREIGN_KEY_CHECKS;');
  lines.push('SET SQL_MODE = @OLD_SQL_MODE;');
  lines.push('');
  lines.push('-- end of dump');
  lines.push('');

  await conn.query('COMMIT');
  transactionOpen = false;
  return {
    sql: Buffer.from(lines.join('\n'), 'utf8'),
    method: 'node',
    counts,
    routines: false,
    triggers: false,
    warnings: '',
  };
  } catch (err) {
    if (transactionOpen) await conn.query('ROLLBACK').catch(() => {});
    throw err;
  }
}

/* ===========================================================================
 * THE UPLOADS
 * ======================================================================== */

/**
 * Read every file in the uploads directory.
 *
 * THESE FILES ARE ALREADY ENCRYPTED, one by one, each with its own IV and its own
 * trailing HMAC (see encryptFile in src/crypto.js). Copying them into the archive
 * is therefore about COMPLETENESS, not confidentiality - it adds no protection to
 * the CVs themselves, and it is not trying to. What it adds is the guarantee that
 * a restore has the bytes the resumes rows refer to. The outer seal protects the
 * filenames and sizes, which is a different problem and the subject of the note
 * at the top of this file.
 *
 * Every file is authenticated before it is accepted. Merely seeing CVENC magic is
 * not enough: a truncated file still has that prefix. For files named by a resume
 * row, the embedded MAC, encrypted size, plaintext size and keyed fingerprint are
 * also checked against the database. A backup that preserves already-corrupt or
 * mismatched bytes is evidence, but it is not a recovery point and must not be
 * reported as one.
 */
async function collectUploads(resumeRows, keys) {
  const dir = config.upload.dir;
  const expected = new Map();
  for (const row of resumeRows) {
    if (expected.has(row.stored_filename)) {
      throw new Error(`More than one resume row names ${row.stored_filename}.`);
    }
    expected.set(row.stored_filename, row);
  }

  let dirents;
  try {
    dirents = await fsp.readdir(dir, { withFileTypes: true });
  } catch (err) {
    if (err.code === 'ENOENT') {
      if (resumeRows.length > 0) {
        throw new Error(
          `The uploads directory is missing, but ${resumeRows.length} resume row(s) refer to files.`
        );
      }
      return { files: [], missingDir: true, plaintextCount: 0, totalBytes: 0 };
    }
    throw err;
  }

  const files = [];
  let totalBytes = 0;
  const seen = new Set();

  // Sorted, so two archives of the same folder pack in the same order.
  for (const dirent of dirents.sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!dirent.isFile()) {
      throw new Error(
        `The uploads directory contains ${dirent.name}, which is not a regular file. ` +
          'Refusing to silently omit it.'
      );
    }
    const bytes_ = await fsp.readFile(path.join(dir, dirent.name));
    if (!cryptoModule.looksEncrypted(bytes_)) {
      throw new Error(
        `Upload ${dirent.name} is not encrypted. Run npm run db:migrate-encrypt before backing up.`
      );
    }

    let plaintext;
    try {
      plaintext = cryptoModule.decryptFile(keys, bytes_);
    } catch (err) {
      throw new Error(`Upload ${dirent.name} failed its encrypted-file integrity check: ${err.message}`);
    }

    const row = expected.get(dirent.name);
    if (!row) {
      throw new Error(
        `Encrypted upload ${dirent.name} has no matching resumes row. ` +
          'Refusing to create an archive that the strict restore path would reject.'
      );
    }

    seen.add(dirent.name);
    const embeddedMac = bytes_.subarray(bytes_.length - 32).toString('hex');
    if (!macMatches(row.file_mac, embeddedMac)) {
      throw new Error(`Upload ${dirent.name} does not match resumes.file_mac for row ${row.id}.`);
    }
    if (Number(row.encrypted_size_bytes) !== bytes_.length) {
      throw new Error(
        `Upload ${dirent.name} is ${bytes_.length} bytes, but row ${row.id} records ` +
          `${row.encrypted_size_bytes}.`
      );
    }
    if (Number(row.file_size_bytes) !== plaintext.length) {
      throw new Error(
        `Upload ${dirent.name} decrypts to ${plaintext.length} bytes, but row ${row.id} records ` +
          `${row.file_size_bytes}.`
      );
    }
    const fingerprint = cryptoModule.contentFingerprint(keys, plaintext);
    if (!macMatches(row.content_fingerprint, fingerprint)) {
      throw new Error(
        `Upload ${dirent.name} does not match the keyed content fingerprint in row ${row.id}.`
      );
    }

    totalBytes += bytes_.length;
    files.push({ name: dirent.name, bytes: bytes_, encrypted: true });
  }

  const missing = resumeRows.filter((row) => !seen.has(row.stored_filename));
  if (missing.length > 0) {
    throw new Error(
      `${missing.length} resume row(s) refer to missing uploads. First missing file: ` +
        `${missing[0].stored_filename} (resume row ${missing[0].id}).`
    );
  }

  return { files, missingDir: false, plaintextCount: 0, totalBytes };
}

function reopenAndValidateArchive(keys, sealed) {
  const container = zlib.gunzipSync(cryptoModule.decryptBackup(keys, sealed));
  backupFormat.unpackContainer(container);
  return container;
}

/**
 * Publish a completed archive without ever exposing a partial final filename.
 *
 * A unique mode-0600 temporary file is written and verified first. link() then
 * creates the final name atomically and fails if that name already exists; unlike
 * rename(), it cannot silently replace an older backup on POSIX or Windows.
 */
async function writeArchiveAtomic(outputPath, sealed, keys, expectedContainer) {
  const directory = path.dirname(outputPath);
  await fsp.mkdir(directory, { recursive: true });
  const temporary = path.join(
    directory,
    `.${path.basename(outputPath)}.${process.pid}.${cryptoModule.randomToken(9)}.partial`
  );

  let published = false;
  try {
    const handle = await fsp.open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(sealed);
      await handle.sync();
    } finally {
      await handle.close();
    }

    const onDisk = await fsp.readFile(temporary);
    const reopened = reopenAndValidateArchive(keys, onDisk);
    if (!reopened.equals(expectedContainer)) {
      throw new Error('The bytes read back from disk do not match the packed backup container.');
    }

    await fsp.link(temporary, outputPath);
    published = true;

    /* Flush the directory entry where supported. Windows may refuse directory
     * handles; the archive data itself was already fsynced above. */
    let directoryHandle = null;
    try {
      directoryHandle = await fsp.open(directory, 'r');
      await directoryHandle.sync();
    } catch (err) {
      console.error(
        `  ${yellow('warning:')} the archive is published, but the directory entry could not ` +
          `be fsynced: ${err.message}`
      );
    } finally {
      if (directoryHandle) await directoryHandle.close().catch(() => {});
    }
  } finally {
    await fsp.unlink(temporary).catch((err) => {
      if (err.code !== 'ENOENT') {
        console.error(`  ${yellow('warning:')} could not remove temporary archive ${temporary}: ${err.message}`);
      }
    });
  }

  if (!published) {
    throw new Error('The completed archive could not be published to its final path.');
  }
}

/* ===========================================================================
 * MAIN
 * ======================================================================== */

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.help) {
    console.log(HELP);
    return;
  }

  /* --- the refusals, before any work ------------------------------------- */

  if (startupError) {
    if (/ENCRYPTION_KEY/.test(startupError.message)) {
      refuse('there is no usable ENCRYPTION_KEY, so nothing can be sealed.', [
        'The archive is encrypted with a sub-key derived from ENCRYPTION_KEY.',
        'Writing it unencrypted is not offered: the manifest alone lists every',
        '  filename and size, and the dump exposes blind indexes in the clear.',
        'Generate a key with:  npm run keygen',
        'Then put it in .env as:  ENCRYPTION_KEY=<the value>',
        `(the underlying error was: ${startupError.message.split('\n')[0]})`,
      ]);
    }
    refuse(`the configuration could not be loaded. ${startupError.message}`, [
      'Copy .env.example to .env and fill it in, if you have not already.',
    ]);
  }

  if (!config.encryption.enabled || !config.encryption.keys) {
    refuse('ENCRYPTION_ENABLED is false, so there is no key ring to seal with.', [
      'That setting exists only so scripts/migrate-encrypt.js can convert old',
      '  plaintext rows. It is not a supported state to run backups in.',
      'Set ENCRYPTION_ENABLED=true in .env (or remove the line - true is the default).',
    ]);
  }

  const keys = config.encryption.keys;
  const startedAt = new Date();

  console.log(`\n${bold('CV Collector: encrypted backup')}`);
  console.log(`  database : ${config.db.database} at ${config.db.host}:${config.db.port}`);

  /* --- work out where it is going, before spending time on the dump ------- */

  let outputPath;
  if (options.out) {
    const resolved = path.resolve(options.out);
    /* A directory is accepted and the generated name is used inside it, because
     * "--out D:\backups" is what people type and refusing it is pointless
     * pedantry. Checked with stat rather than by looking for a trailing slash:
     * the intent is "is this a directory", not "did they type a separator". */
    const isDirectory = await fsp
      .stat(resolved)
      .then((s) => s.isDirectory())
      .catch(() => false);
    outputPath = isDirectory
      ? path.join(resolved, generatedFilename(startedAt))
      : resolved;
  } else {
    outputPath = path.join(config.projectRoot, 'backups', generatedFilename(startedAt));
  }

  /* --- the dump ---------------------------------------------------------- */

  /* Own connection rather than src/db.js's pool, for one specific reason:
   * dateStrings.
   *
   * The pool is configured with timezone: 'local', so mysql2 turns every DATETIME
   * into a JavaScript Date. Formatting a Date back into a string for the dump
   * means a round trip through the local timezone and through millisecond
   * rounding, and DATETIME(3) versus DATETIME(0) columns round differently. For
   * audit_log that is not a cosmetic risk: occurred_at is one of the fields the
   * chain hash covers, so a timestamp that shifts by one second on restore turns
   * a perfectly good audit log into one that reports tampering. dateStrings tells
   * mysql2 to hand back the exact characters MySQL holds, so the dump carries the
   * value rather than an interpretation of it. */
  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    database: config.db.database,
    dateStrings: true,
    connectTimeout: 10_000,
  });

  let dump;
  let counts;
  let resumeInventory;
  let auditHead;
  let headInfo;

  try {
    /*
     * Bracket the dump with two independently verified states. mysqldump owns
     * its snapshot connection, so our connection cannot join that transaction.
     * Requiring the keyed audit head and resume inventory to be identical before
     * and after proves that no normal application write crossed the snapshot.
     */
    const externalBefore = await readExternalHeadStrict(keys);
    const stateBefore = await inspectDatabaseState(conn, keys, externalBefore.head);
    const found = await findMysqldump();

    if (found) {
      console.log(`  dump via : ${found.version}`);
      console.log(dim(`             ${found.command}`));
      try {
        dump = await dumpWithMysqldump(found.command);
      } catch (err) {
        if (err.code === 'ERR_CREDENTIAL_CLEANUP' || err.credentialCleanupFailed) throw err;
        /* mysqldump was there and failed. Say exactly what went wrong and what to
         * do, then fall back rather than leaving the operator with no backup at
         * all - but never silently: an operator who is not told they got the
         * reduced dump cannot plan a restore around it. */
        console.error(`\n  ${yellow('mysqldump failed')} - ${String(err.stderr || err.message).trim()}\n`);
        const stderr = String(err.stderr || '');
        if (/access denied/i.test(stderr)) {
          console.error(
            `  mysqldump could not SELECT one of the four application tables with this account.`
          );
        } else if (/unknown database/i.test(stderr)) {
          console.error(`  The database "${config.db.database}" does not exist. Run:  npm run db:setup`);
        }
        console.error(`\n  ${dim('Falling back to the in-Node dump instead.')}`);
        dump = await dumpWithNode(conn);
      }
    } else {
      console.log(`  dump via : ${yellow('in-Node fallback')} ${dim('(no mysqldump binary found)')}`);
      dump = await dumpWithNode(conn);
    }

    const externalAfter = await readExternalHeadStrict(keys);
    const stateAfter = await inspectDatabaseState(conn, keys, externalAfter.head);
    if (!sameDatabaseState(stateBefore, stateAfter)) {
      throw new Error(
        'The database changed while the dump was being taken. No archive was written; ' +
          'run the backup again so its database, uploads and audit head share one cutoff.'
      );
    }

    if (dump.counts) {
      for (const table of backupFormat.TABLES) {
        if (Number(dump.counts[table]) !== stateAfter.counts[table]) {
          throw new Error(
            `The in-Node dump wrote ${dump.counts[table]} ${table} rows, but the ` +
              `verified snapshot contains ${stateAfter.counts[table]}.`
          );
        }
      }
    }
    counts = {
      source: 'verified stable state bracketing the dump',
      tables: stateAfter.counts,
    };
    resumeInventory = stateAfter.resumes;
    auditHead = externalAfter.bytes;
    headInfo = externalAfter.head;
  } finally {
    await conn.end();
  }

  if (dump.warnings) {
    console.log(dim(`  mysqldump said: ${dump.warnings.replace(/\n/g, ' | ')}`));
  }

  /* --- the uploads ------------------------------------------------------- */

  const uploads = await collectUploads(resumeInventory, keys);

  /* --- assemble ---------------------------------------------------------- */

  const entries = [
    { name: backupFormat.DUMP_ENTRY, bytes: dump.sql },
    ...uploads.files.map((f) => ({
      /* Forward slashes and no drive letter: the name is a relative label, not a
       * path on this machine. See the zip-slip note at the top. */
      name: `${backupFormat.UPLOADS_PREFIX}${f.name}`,
      bytes: f.bytes,
      encrypted: f.encrypted,
    })),
  ];
  if (auditHead) entries.push({ name: backupFormat.HEAD_ENTRY, bytes: auditHead });

  const manifest = {
    format: CONTAINER_FORMAT,
    created_at: startedAt.toISOString(),
    /* The same wall-clock reading as the filename, using audit.js's formatter so
     * there is one definition of "local time as text" in the project rather than
     * two that can drift. */
    created_at_local: auditModule.formatDateTime3(startedAt),
    app: { name: pkg.name, version: pkg.version },
    node: process.version,

    db: {
      /* Host, port and database only. No user, and emphatically no password -
       * a manifest is an inventory, not a credential store, and a restore is
       * expected to supply its own connection details. */
      name: config.db.database,
      host: config.db.host,
      port: config.db.port,
    },

    dump: {
      method: dump.method === 'mysqldump' ? 'mysqldump binary' : 'generated in Node',
      includes_routines: false,
      includes_triggers: false,
      tables: [...backupFormat.TABLES],
      /* Named so a restore knows what it must recreate from db/*.sql first,
       * rather than discovering it from a failing query. */
      excludes: [
        'view v_candidate_submissions',
        'stored procedures',
        'triggers',
        'users',
        'grants',
      ],
      row_counts: counts.tables,
      row_counts_source: counts.source,
    },

    uploads: {
      /* Relative to the project root, so the manifest describes a layout rather
       * than one machine's directory tree. */
      dir: path.relative(config.projectRoot, config.upload.dir).split(path.sep).join('/'),
      count: uploads.files.length,
      bytes: uploads.totalBytes,
      not_encrypted: uploads.plaintextCount,
    },

    audit_head: auditHead
      ? { included: true, seq: headInfo.seq }
      : { included: false, reason: 'logs/audit-head.json did not exist when the backup was taken' },

    entry_count: entries.length,
    entries: entries.map((e) => ({
      name: e.name,
      bytes: e.bytes.length,
      /* Recorded per upload so a restore can see, without decrypting anything,
       * that a particular file predates the encryption migration. */
      ...(e.encrypted === undefined ? {} : { encrypted: e.encrypted }),
    })),
  };

  const container = backupFormat.packContainer(manifest, entries);

  /* level 9. A backup is written once and read almost never, so trading a second
   * of CPU for a smaller file is the right way round - the opposite of the
   * default, which is tuned for streams that are compressed constantly. */
  const compressed = zlib.gzipSync(container, { level: 9 });

  const sealed = cryptoModule.encryptBackup(keys, compressed);

  /* SELF-CHECK BEFORE CLAIMING SUCCESS.
   *
   * Open the archive we just produced, in memory, and confirm it comes back byte
   * for byte. It costs a fraction of a second and it converts the one lie a
   * backup tool can tell - "written" when the file cannot be read - into a loud
   * failure while the operator is still watching. It exercises the whole path:
   * the HMAC, the key ring, the gzip round trip and the framing. */
  const reopened = reopenAndValidateArchive(keys, sealed);
  if (!reopened.equals(container)) {
    refuse('the archive did not survive its own verification, so it has NOT been written.', [
      'The sealed bytes did not decrypt back to what was packed.',
      'This should be impossible - treat it as a hardware or memory fault and',
      '  do not rely on any recent backup until you know why.',
    ]);
  }

  /* --- write it out ----------------------------------------------------- */

  await writeArchiveAtomic(outputPath, sealed, keys, container);

  /* --- the report ------------------------------------------------------- */

  heading('WHAT WENT IN');
  for (const table of DUMP_TABLES) {
    const n = counts.tables[table.name];
    console.log(`  ${table.name.padEnd(18)}${String(n).padStart(7)} row${n === 1 ? '' : 's'}`);
  }
  console.log(
    `  ${'uploads'.padEnd(18)}${String(uploads.files.length).padStart(7)} file` +
      `${uploads.files.length === 1 ? '' : 's'}   ${dim(`(${bytes(uploads.totalBytes)})`)}`
  );
  console.log(
    `  ${'audit head file'.padEnd(18)}${
      auditHead
        ? `${green('included')}${headInfo ? dim(`  (log ends at seq ${headInfo.seq})`) : ''}`
        : yellow('  MISSING')
    }`
  );
  console.log(dim(`  row counts: ${counts.source}`));

  if (uploads.missingDir) {
    console.log(
      `\n  ${dim('The uploads directory does not exist yet, so no files were archived.')}`
    );
  }
  if (uploads.plaintextCount > 0) {
    console.log(
      `\n  ${yellow(`${uploads.plaintextCount} uploaded file(s) are NOT encrypted`)} - they predate the\n` +
        `  migration and are in this archive as plaintext. Fix the originals with:\n` +
        `  npm run db:migrate-encrypt`
    );
  }
  if (!auditHead) {
    console.log(
      `\n  ${yellow('No logs/audit-head.json to include.')} It appears with the first audited\n` +
        `  event, so on a log that has never been written to this is expected. Until it\n` +
        `  exists, a restored audit log cannot be checked for TAIL TRUNCATION - the chain\n` +
        `  itself cannot tell you how long it is meant to be.`
    );
  }
  console.log(
    `\n  ${dim('The dump intentionally excludes views, routines and triggers because MySQL')}\n` +
      `  ${dim('client DELIMITER directives are not server SQL. Recreate schema code after')}\n` +
      `  ${dim('restoring with: npm run db:setup')}`
  );

  heading('SIZES');
  const percent = container.length === 0 ? 0 : Math.round((compressed.length / container.length) * 100);
  console.log(`  container, uncompressed   ${bytes(container.length).padStart(10)}`);
  console.log(
    `  gzipped                   ${bytes(compressed.length).padStart(10)}   ` +
      dim(`(${percent}% of uncompressed)`)
  );
  console.log(
    `  sealed on disk            ${bytes(sealed.length).padStart(10)}   ` +
      dim(`(+${sealed.length - compressed.length} bytes of magic, IV, padding and HMAC)`)
  );

  heading('WRITTEN');
  console.log(`  ${bold(outputPath)}`);
  console.log(`  ${green('verified')} ${dim('- the archive re-opens and matches what was sealed')}`);

  console.log(
    `\n  ${bold(yellow('THIS FILE IS WORTHLESS WITHOUT ENCRYPTION_KEY.'))}\n` +
      `  There is no recovery path, no reset, and no support line. Losing the key\n` +
      `  loses the data as completely as losing the archive.\n` +
      `\n  So back the key up ${bold('SEPARATELY')}: put it in a password manager, or in the\n` +
      `  organisation's secret store. Not in this folder. Not in a file beside the\n` +
      `  archive, or on the same disk, or in the same cloud bucket - a key stored\n` +
      `  next to the thing it opens is decoration, and it converts one stolen backup\n` +
      `  into one stolen database.\n` +
      `\n  ${dim('Key rotation is currently fail-closed rather than partially rewriting data.')}\n` +
      `  ${dim('If a future complete rotation changes the master key, archives sealed with')}\n` +
      `  ${dim('the old key will still need that OLD key until those archives expire.')}\n`
  );
}

function reportFailure(err) {
  /* The last resort. Anything that reaches here is a bug or an environment
   * problem the specific handlers above did not anticipate, so translate the
   * handful that are genuinely common and print the rest honestly rather than
   * pretending to understand them. */
  console.error(`\n${red('The backup FAILED and no archive was written.')}`);
  console.error(`  ${err.code ? `${err.code}: ` : ''}${err.message}\n`);

  if (err.code === 'ECONNREFUSED') {
    console.error(`  Cannot reach MySQL at ${config ? `${config.db.host}:${config.db.port}` : 'the configured host'}.`);
    console.error('  - Is the MySQL service running? Check services.msc for MySQL80.');
    console.error(`  - Is the port right? This project defaults to 3307, not 3306.`);
  } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
    console.error(`  MySQL refused the login. Check DB_USER and DB_PASSWORD in .env.`);
  } else if (err.code === 'ER_NO_SUCH_TABLE') {
    console.error('  A table is missing. Create the schema first:  npm run db:setup');
  } else if (err.code === 'EACCES' || err.code === 'EPERM') {
    console.error('  Permission denied writing the archive. Choose a path you can write');
    console.error('  to with --out, or run the command from an account that can.');
  } else if (err.code === 'EEXIST') {
    console.error(`  ${err.dest || err.path || 'The requested output path'} already exists.`);
    console.error('  Backups are never overwritten. Choose a different --out path.');
  } else if (err.code === 'ENOSPC') {
    console.error('  The disk is full. The temporary partial archive was removed and the final');
    console.error('  filename was never published. Free some space and run it again.');
  } else if (err.code === 'ERR_CREDENTIAL_CLEANUP' || err.credentialCleanupFailed) {
    console.error('  A temporary file containing MySQL credentials could not be removed.');
    console.error('  Remove the exact private temp directory named above before retrying.');
  }
  console.error('');
  process.exit(1);
}

if (require.main === module) {
  main().catch(reportFailure);
}

module.exports = {
  dumpWithNode,
  inspectDatabaseState,
  collectUploads,
  reopenAndValidateArchive,
  writeArchiveAtomic,
};
