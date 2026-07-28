/**
 * scripts/audit-verify.js
 * ---------------------------------------------------------------------------
 *   npm run audit:verify
 *   npm run audit:verify -- --limit 100
 *   npm run audit:verify -- --explain
 *
 * Walks the audit log from genesis and reports whether it has been tampered
 * with. This is the script that answers the question the whole audit design
 * exists for: "can a database administrator delete or alter activity without me
 * finding out?"
 *
 * It is a thin front end over audit.verifyChain(). All of the cryptography lives
 * in src/audit.js and src/crypto.js; everything here is presentation. That split
 * is deliberate - a verifier that reimplements the hashing would eventually drift
 * from the writer, and the symptom of that drift is an alarm on a log nobody
 * touched, which trains you to ignore the alarm.
 *
 * ===========================================================================
 *  WHY THE OUTPUT IS THE DELIVERABLE
 * ===========================================================================
 * "ok" is almost useless on its own. An integrity check that overclaims is worse
 * than no check at all, because it converts a narrow mathematical fact ("these
 * bytes are unchanged") into a broad false belief ("nothing bad happened"). So a
 * passing run here prints what has been PROVEN and, at the same length, what has
 * NOT. A failing run explains, per kind of problem, what someone would have had
 * to do to produce it and which entries are still trustworthy.
 *
 * ===========================================================================
 *  EXIT CODE CONTRACT - this is the script a scheduled task runs
 * ===========================================================================
 *   0  The chain verified. Warnings may have been printed (see below); nothing
 *      indicates tampering.
 *   1  Either a fatal problem was found, OR the check could not be completed
 *      (database unreachable, schema missing, key unreadable).
 *
 * Those two cases share exit code 1 on purpose. A monitor that treats "I could
 * not check" as success is worse than useless: it reports healthy for as long as
 * it stays broken, which is exactly the window an attacker wants. Non-zero here
 * means "a human must look", and both cases qualify.
 *
 * Only 'head-file-missing' is a warning rather than a failure, because on a fresh
 * install nothing has been logged yet and the file appears with the first entry.
 * verifyChain() marks that one with severity: 'warning' and this script honours
 * that flag rather than keeping its own list - one source of truth.
 *
 * This script only ever SELECTs. It is safe to run against production, and safe
 * to run on a timer.
 */

'use strict';

const path = require('node:path');

const config = require('../src/config');
const audit = require('../src/audit');
const db = require('../src/db');

/* ANSI colours, skipped when the output is redirected to a file. A scheduled task
 * pipes this into a log or an email, and escape sequences there are noise that
 * can also break naive alerting regexes. */
const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const cyan = (s) => (tty ? `\x1b[36m${s}\x1b[0m` : s);

const HEAD_FILE_RELATIVE = path.relative(config.projectRoot, audit.HEAD_FILE);

/* ===========================================================================
 * WHAT EACH KIND OF PROBLEM MEANS
 *
 * One entry per kind returned by verifyChain(). Keeping the operator-facing
 * explanation in a table rather than inline means adding a check to audit.js is
 * a two-line change here, and means nothing can be explained in two different
 * ways in two different branches.
 *
 * `attack` is the important field: what someone would have had to DO to produce
 * this signal. "Chain break at seq 148" means nothing to most people; "somebody
 * with DELETE privilege removed a row, and could not repair the chain afterwards
 * because that needs the key" is actionable.
 * ======================================================================== */

const KINDS = Object.freeze({
  'sequence-gap': {
    title: 'MISSING ENTRIES - the sequence number skips',
    meaning:
      'seq is not contiguous. Entries that were written are no longer present.',
    attack:
      'A DELETE against audit_log. Note that a gap here is real evidence and not ' +
      'ordinary wear: seq is not an AUTO_INCREMENT column, it is taken from ' +
      'audit_chain_head under a row lock inside the appending transaction, so a ' +
      'rolled-back transaction reuses its number instead of burning it. Normal ' +
      'operation cannot produce a gap.',
    action:
      'The web application account has no DELETE privilege (db/02_least_privilege_user.sql), ' +
      'so this was done by an account that does - an administrator, or something ' +
      'using administrator credentials.',
  },

  'row-mac': {
    title: 'AN ENTRY WAS EDITED IN PLACE',
    meaning:
      "The entry's own fields no longer match the HMAC stored with them. One or " +
      'more columns were changed after the row was written.',
    attack:
      'A single UPDATE on one column - swapping an IP address, blanking an actor, ' +
      'rewriting the detail blob. The values may still decrypt perfectly; what ' +
      'gives it away is the HMAC, which is bound to seq and covers every stored ' +
      'byte, and which cannot be recomputed without ENCRYPTION_KEY.',
    action:
      'Treat this entry and everything after it as unreliable, and read the entries ' +
      'immediately before it - they are intact, and they are the last trustworthy ' +
      'account of what was happening.',
  },

  'chain-break': {
    title: 'THE CHAIN IS BROKEN - an entry was removed, inserted or reordered',
    meaning:
      "This entry's prev_hash does not match the hash of the entry before it, so " +
      'the linked list no longer joins up at this point.',
    attack:
      'Anything that changes which entry follows which: deleting a row, inserting ' +
      'a forged one, or altering an earlier row so its hash changed. Repairing the ' +
      'chain afterwards means recomputing every hash from the break onwards, and ' +
      'because the chain is HMAC-keyed rather than a plain SHA-256 chain, that is ' +
      'not arithmetic anyone can do - it needs ENCRYPTION_KEY.',
    action:
      'This is the signal the whole design exists to produce. It is not repairable ' +
      'and it is not deniable. Preserve the table before doing anything else.',
  },

  'entry-hash': {
    title: 'A STORED HASH DOES NOT MATCH ITS OWN ROW',
    meaning:
      'The entry_hash column is not what this row hashes to.',
    attack:
      'The row was edited AND somebody tried to update its hash to match - but ' +
      'produced a value they could not compute correctly, because the hash is an ' +
      'HMAC. This is what a concealment attempt looks like when the attacker has ' +
      'every database privilege and no key.',
    action:
      'Read this together with any chain-break at the same or the following seq. ' +
      'Both firing at once is a rewrite attempt rather than accidental corruption.',
  },

  'head-missing': {
    title: 'THE HEAD ROW IS GONE',
    meaning:
      'audit_chain_head has no row, so the log has no recorded endpoint at all.',
    attack:
      'On a system that has never logged anything this is an incomplete install. ' +
      'On a system with entries in audit_log it is not: the head row is what makes ' +
      'the length of the log a fact, and removing it is the first move in shortening ' +
      'the log without leaving a disagreement behind.',
    action:
      'If audit_log is also empty, run: npm run db:setup . If audit_log has entries, ' +
      'this is tampering - do not recreate the row, because a fresh head row would ' +
      'destroy the evidence of what the old one said.',
  },

  'head-mismatch': {
    title: 'THE HEAD ROW DISAGREES WITH THE LOG',
    meaning:
      'The head row inside the database names a different last entry than the log ' +
      'actually ends at.',
    attack:
      'Head ahead of the log means the newest entries were deleted and the head was ' +
      'left behind. Log ahead of the head means the head was rolled back or edited. ' +
      'Either way the two were written by different hands.',
    action:
      'One caveat before you escalate: this check reads the entries and the head at ' +
      'slightly different moments, so an append that lands in between can leave the ' +
      'head legitimately one ahead. A discrepancy of one that disappears on a second ' +
      'run is that race. A larger gap, or one that repeats, is not.',
  },

  'head-mac': {
    title: 'THE HEAD ROW WAS EDITED',
    meaning:
      "The head row's MAC does not verify, so last_seq or last_entry_hash was " +
      'changed by someone who could not recompute the signature.',
    attack:
      'Precisely the edit that would be needed to make a shortened log look ' +
      'self-consistent: delete the tail, then adjust the head to match. The MAC over ' +
      '(last_seq, last_entry_hash) is what turns that from a silent fix into this ' +
      'message.',
    action:
      'Compare against ' + HEAD_FILE_RELATIVE + ', which is signed with the same key ' +
      'and lives outside the database.',
  },

  'head-file-forged': {
    title: 'THE SIGNED HEAD FILE WAS EDITED',
    meaning:
      `${HEAD_FILE_RELATIVE} exists but its MAC does not verify.`,
    attack:
      'Somebody with write access to the filesystem changed the file without the key. ' +
      'There is no benign reason to edit this file by hand, and editing it is exactly ' +
      'what concealing a tail truncation requires.',
    action:
      'Do not delete or regenerate the file. Keep it as evidence and check who has ' +
      'write access to the logs directory.',
  },

  'head-file-lag': {
    title: 'THE SIGNED EXTERNAL CHECKPOINT IS BEHIND THE DATABASE',
    meaning:
      'Committed audit entries exist beyond the last entry witnessed by the signed ' +
      `checkpoint in ${HEAD_FILE_RELATIVE}.`,
    attack:
      'The usual cause is an interrupted or failed filesystem write after the audit ' +
      'transaction committed. It is also the exact incomplete state an operator must ' +
      'not call durable: MySQL contains the activity, but the independent endpoint ' +
      'needed to detect a later tail deletion has not caught up.',
    action:
      'Treat this as an availability and integrity incident. Preserve both copies, ' +
      'repair write access to the logs directory, then complete a required audited ' +
      'operation or restore the verified current head through a controlled repair.',
  },

  'tail-truncated': {
    title: 'ENTRIES WERE DELETED FROM THE END OF THE LOG',
    meaning:
      'The signed head file records a later entry than the log now contains.',
    attack:
      'A DELETE against the newest rows. This is the one attack a hash chain cannot ' +
      'see by itself: what remains after a tail truncation is internally perfect, ' +
      'just shorter, because nothing inside the log records how long it ought to be. ' +
      'The file outside the database is the only reason this is visible, and its MAC ' +
      'is why it could not simply be adjusted to match.',
    action:
      'Everything up to the last surviving entry is intact and still usable as ' +
      'evidence. What is missing is the most recent activity - which is, of course, ' +
      'the activity somebody wanted gone.',
  },

  'head-file-missing': {
    title: 'NO SIGNED HEAD FILE - one check could not run',
    meaning:
      `${HEAD_FILE_RELATIVE} is absent, so the log's length cannot be confirmed ` +
      'against anything outside the database.',
    attack:
      'On a fresh install this is normal: nothing has been logged yet and the file is ' +
      'written with the first entry. On a system that HAS been logging, treat a ' +
      'vanished head file as suspicious in its own right. Without it, only the ' +
      'in-database head vouches for where the log ends - and an attacker who can ' +
      'delete entries can also touch that row. The MAC stops them minting a NEW head, ' +
      'but an OLD head recovered from a backup or the binary log is already validly ' +
      'signed for a shorter log.',
    action:
      'If entries exist, back the log up now and find out why the file disappeared. ' +
      'The file is rewritten after the next append, so it will quietly reappear and ' +
      'stop asking the question.',
  },
});

/* Report order: per-entry checks in the order verifyChain performs them, then the
 * head checks, then the warning. Deterministic output matters for a script whose
 * output gets diffed between runs. */
const KIND_ORDER = Object.freeze([
  'sequence-gap',
  'row-mac',
  'chain-break',
  'entry-hash',
  'head-missing',
  'head-mismatch',
  'head-mac',
  'head-file-forged',
  'head-file-lag',
  'tail-truncated',
  'head-file-missing',
]);

/* The kinds where the ENTRY AT THAT SEQ is itself in doubt, as opposed to the
 * head-level kinds, where every surviving entry is fine and the question is
 * whether entries are missing from the end. Mixing the two when computing "the
 * earliest affected entry" would understate how much of the log is still good. */
const IN_CHAIN_KINDS = new Set(['sequence-gap', 'row-mac', 'chain-break', 'entry-hash']);

/* ===========================================================================
 * ARGUMENTS
 * ======================================================================== */

/**
 * Parse the command line.
 *
 * Unrecognised flags are a hard error rather than being ignored. On a verifier
 * that runs unattended, a silently swallowed typo is a trap: `--limit=50` and
 * `--limt 50` would both appear to check the whole chain, and the operator would
 * never learn that the flag they thought they passed did nothing. Both spellings
 * of --limit are accepted for the same reason - people write each of them.
 */
function parseArgs(argv) {
  const options = { limit: null, help: false, explain: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];

    if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg === '--explain') {
      options.explain = true;
    } else if (arg === '--limit' || arg.startsWith('--limit=')) {
      const raw = arg.startsWith('--limit=') ? arg.slice('--limit='.length) : argv[++i];
      const n = Number(raw);
      if (raw === undefined || !Number.isInteger(n) || n <= 0) {
        return {
          error:
            `--limit needs a positive whole number of entries, got ${JSON.stringify(raw)}.\n` +
            '  For example:  npm run audit:verify -- --limit 100',
        };
      }
      options.limit = n;
    } else {
      return {
        error:
          `Unrecognised argument ${JSON.stringify(arg)}.\n` +
          '  See:  npm run audit:verify -- --help',
      };
    }
  }

  return options;
}

function printHelp() {
  console.log(`
${bold('Verify the audit log has not been tampered with')}

  npm run audit:verify                    check the whole chain
  npm run audit:verify -- --limit 100     check only the first 100 entries
  npm run audit:verify -- --explain       what a keyed hash chain does and does
                                          not prove, in plain language
  npm run audit:verify -- --help          this text

${bold('Exit codes')}
  0   verified - no tampering found (warnings may still be printed)
  1   a fatal problem was found, OR the check could not be completed

  Both failure cases share exit 1 deliberately: a scheduled check that reports
  success when it could not actually run is worse than having no check.

${bold('Notes')}
  Read-only. Nothing in this script writes to the database or to disk, so it is
  safe to run against production and safe to run on a timer.

  It needs ENCRYPTION_KEY from the app vault, because every check is a keyed HMAC. That is
  the point: an administrator holding every MySQL privilege can neither pass this
  check on a log they edited, nor run it.
`);
}

/* ===========================================================================
 * SUMMARY
 * ======================================================================== */

/**
 * Fetch just enough metadata to describe the set of entries that was checked.
 *
 * verifyChain() returns the count and the last seq but not the timestamps, and
 * "412 entries covering 1 July to 26 July" is the line that tells an operator at
 * a glance whether the log spans what they expected - a log that begins
 * yesterday on a system deployed last year is itself a finding.
 *
 * Two details matter here:
 *
 *   * The ORDER BY and LIMIT mirror verifyChain() exactly, so this describes the
 *     rows that were actually checked and not some other subset.
 *   * The timestamps are rendered through audit.formatDateTime3(), the same
 *     formatter the append path and the verify path use, so what is printed is
 *     the exact string the chain hash covers rather than a re-rendering of it.
 *
 * LIMIT is interpolated rather than bound, matching audit.js: Number() has
 * already forced it to a number, so there is nothing left that could be SQL, and
 * MySQL's prepared-statement support for a placeholder in LIMIT is inconsistent
 * across versions.
 */
async function chainMetadata(limit) {
  const rows = await db.query(
    'SELECT seq, occurred_at FROM audit_log ORDER BY seq ASC' +
      (limit ? ` LIMIT ${Number(limit)}` : '')
  );

  if (rows.length === 0) {
    return { count: 0, firstSeq: null, lastSeq: null, firstAt: null, lastAt: null };
  }

  const stamp = (value) =>
    value instanceof Date ? audit.formatDateTime3(value) : String(value);

  return {
    count: rows.length,
    firstSeq: Number(rows[0].seq),
    lastSeq: Number(rows[rows.length - 1].seq),
    firstAt: stamp(rows[0].occurred_at),
    lastAt: stamp(rows[rows.length - 1].occurred_at),
  };
}

function printSummary(result, meta, options) {
  const head = result.head;

  console.log(`\n${bold(cyan('Audit chain verification'))}`);
  console.log(dim('-'.repeat(52)));

  console.log(`  database        ${config.db.database} on ${config.db.host}:${config.db.port}`);
  console.log(`  entries checked ${result.entries}${options.limit ? dim(`  (--limit ${options.limit})`) : ''}`);

  if (result.entries === 0) {
    /* Deliberately NOT worded as "nothing has been logged yet". An empty table is
     * also what a TRUNCATE leaves behind, and the summary must not talk an
     * operator out of a finding before the checks below have had their say. */
    console.log(`  seq range       ${dim('(no entries present)')}`);
    console.log(`  chain head      ${dim('genesis - 64 zeros, i.e. an empty chain')}`);
    return;
  }

  const contiguous = meta.count === meta.lastSeq - meta.firstSeq + 1;
  console.log(
    `  seq range       ${meta.firstSeq} to ${meta.lastSeq}  ` +
      (contiguous ? dim('(contiguous)') : red('(NOT contiguous - see below)'))
  );
  console.log(`  first entry     ${meta.firstAt}`);
  console.log(`  last entry      ${meta.lastAt}`);
  console.log(
    `  chain head      ${String(head.actualHash).slice(0, 12)}${dim('...')}` +
      dim('  (first 12 hex characters of the last entry hash)')
  );

  /* An append landing between verifyChain()'s row query and this one is harmless,
   * but it must be visible - otherwise the numbers printed above and any
   * head-mismatch reported below would look inconsistent for no stated reason. */
  if (!options.limit && meta.lastSeq !== head.actualSeq) {
    console.log(
      dim(
        `  note            the log grew while this ran (checked to seq ${head.actualSeq}, ` +
          `now at ${meta.lastSeq})`
      )
    );
  }
}

/* ===========================================================================
 * THE PASSING CASE - state exactly what has been proven, and what has not
 * ======================================================================== */

function printVerified(result, meta, options) {
  const headFileChecked = !options.limit && Boolean(result.head.file);
  const headChecked = !options.limit;

  console.log(`\n  ${green(bold('CHAIN VERIFIED'))}`);

  if (result.entries === 0) {
    console.log(`
  There is nothing to verify yet - the log is empty. That is the expected state
  of a fresh install, and it is not evidence of anything either way. Log in once
  or submit a CV, then run this again; the first entry creates the chain and the
  signed head file along with it.
`);
    return;
  }

  console.log(`\n  ${bold('PROVEN')}, for the ${result.entries} entr${result.entries === 1 ? 'y' : 'ies'} checked:\n`);
  console.log(
    '  * No entry has been ALTERED. Every row\'s HMAC matches its own stored bytes,\n' +
      '    so not one field has changed since it was written - not a timestamp, not an\n' +
      '    encrypted actor, not a detail blob.'
  );
  console.log(
    '\n  * No entry has been REMOVED, INSERTED or REORDERED. Every entry\'s prev_hash\n' +
      `    matches the hash of the entry before it, and seq runs contiguously from\n` +
      `    ${meta.firstSeq} to ${meta.lastSeq} with no gaps - two independent signals agreeing.`
  );

  if (headFileChecked) {
    console.log(
      '\n  * The log ENDS WHERE IT CLAIMS TO END. The head row inside the database and\n' +
        `    the signed copy outside it (${HEAD_FILE_RELATIVE}) both name the last entry\n` +
        '    present, and both signatures verify. Nothing has been deleted from the end -\n' +
        '    which is the one attack a hash chain cannot see on its own.'
    );
  } else if (headChecked) {
    console.log(
      '\n  * The in-database head row agrees with the last entry present, and its\n' +
        `    signature verifies. But ${HEAD_FILE_RELATIVE} was missing, so nothing\n` +
        '    OUTSIDE the database vouches for the log\'s length. See the warning below:\n' +
        '    tail truncation was NOT ruled out.'
    );
  }

  console.log(
    '\n  * None of this could have been FAKED by a database administrator. Every check\n' +
      '    above is a keyed HMAC, not a public hash, so a shortened or edited log cannot\n' +
      '    be recomputed into a consistent state without ENCRYPTION_KEY - which lives in\n' +
      '    the app vault and which the database itself does not hold.'
  );

  console.log(`\n  ${bold('NOT PROVEN')} - and this half matters just as much:\n`);
  console.log(
    '  * That everything which happened was LOGGED. The chain proves the log is\n' +
      '    intact; it cannot prove the log is complete. A code path that never calls\n' +
      '    the required recorder leaves no entry, and therefore nothing to break.\n' +
      '    Login, logout and accepted code-request paths call recordRequired(), which\n' +
      '    refuses success unless both the DB append and external signed checkpoint\n' +
      '    complete. record() remains best-effort only for observations that do not\n' +
      '    authorise or commit user activity, such as a denied admin-surface probe.'
  );
  console.log(
    '\n  * Nothing about the ACCURACY of the contents. The chain seals the bytes that\n' +
      '    were written. If the application recorded the wrong actor or a misleading\n' +
      '    detail, this check protects that error faithfully and for ever. "Sealed" is\n' +
      '    not "true".'
  );
  console.log(
    '\n  * Nothing DIRECTLY about candidates or resumes. What the audit log gives you\n' +
      '    there is indirect but real: every submission writes an entry, so deleting a\n' +
      '    candidate row leaves its audit entry behind pointing at what existed, and\n' +
      '    deleting that entry too breaks this chain.'
  );
  console.log(
    '\n  * That the log cannot be DESTROYED. An administrator can DROP or TRUNCATE the\n' +
      '    table, and no cryptography prevents that. What is prevented is a quiet,\n' +
      '    selective edit. Destruction is loud; forgery is what had to be stopped.'
  );
  console.log(
    '\n  * That someone holding ENCRYPTION_KEY has not rewritten the log. With the key,\n' +
      '    the chain, the head row and the head file can all be regenerated to agree.\n' +
      '    This construction defends against the adversary the requirement named - an\n' +
      '    administrator with every MySQL privilege and no key.'
  );

  if (options.limit) {
    console.log(
      `\n  ${yellow('HEAD CHECKS WERE SKIPPED')} because --limit was used.\n` +
        `  verifyChain() gates them on the absence of a limit, and correctly so: the\n` +
        `  head describes the END of the log, and comparing it against a deliberately\n` +
        `  truncated read would report a deletion on every single run. So this run says\n` +
        `  nothing about whether entries are missing from the end. Run without --limit\n` +
        `  for that. (A missing head ROW is still reported even with --limit, since that\n` +
        `  is a schema problem rather than an endpoint comparison.)`
    );
  }

  console.log(
    `\n  ${dim('Why that is all this can prove: npm run audit:verify -- --explain')}\n`
  );
}

/* ===========================================================================
 * THE FAILING CASE
 * ======================================================================== */

/** "1, 2, 3 and 4 more" - enough to act on without flooding a log file. */
function formatSeqList(seqs, maxShown = 8) {
  const named = seqs.filter((s) => s !== null && s !== undefined);
  if (named.length === 0) return '(not tied to a particular entry)';
  const shown = named.slice(0, maxShown).join(', ');
  return named.length > maxShown
    ? `${shown} and ${named.length - maxShown} more`
    : shown;
}

function printProblems(result, meta, options) {
  const problems = result.problems;
  const fatal = problems.filter((p) => p.severity !== 'warning');
  const warnings = problems.filter((p) => p.severity === 'warning');

  if (fatal.length > 0) {
    console.log(`\n  ${red(bold('TAMPERING DETECTED'))}`);
    console.log(
      `  ${fatal.length} fatal problem${fatal.length === 1 ? '' : 's'} across ` +
        `${new Set(fatal.map((p) => p.kind)).size} kind${new Set(fatal.map((p) => p.kind)).size === 1 ? '' : 's'}` +
        `${warnings.length ? `, plus ${warnings.length} warning${warnings.length === 1 ? '' : 's'}` : ''}.`
    );
  }

  /* --- the wrong-key trap ----------------------------------------------- */

  /* If EVERY entry fails its own MAC, the overwhelmingly likely cause is not a
   * spectacularly thorough attacker but a changed ENCRYPTION_KEY. Real tampering
   * is surgical - somebody removes the entries that incriminate them. Saying this
   * before an operator declares a breach is worth a great deal, and it is the
   * single most likely false alarm this script can produce.
   *
   * Computed before anything is printed, because the paragraph about which entries
   * survive has to know whether it can point at this note. A dangling "see below"
   * is exactly the sort of small dishonesty that makes an operator distrust the
   * rest of the output. */
  const failedEntrySeqs = new Set(
    fatal.filter((p) => p.kind === 'row-mac' || p.kind === 'entry-hash').map((p) => p.seq)
  );
  const wrongKeySuspected = result.entries > 0 && failedEntrySeqs.size === result.entries;

  /* --- how much of the log survives ------------------------------------- */

  const inChainSeqs = fatal
    .filter((p) => IN_CHAIN_KINDS.has(p.kind) && typeof p.seq === 'number')
    .map((p) => p.seq);

  if (inChainSeqs.length > 0) {
    const earliest = Math.min(...inChainSeqs);
    console.log(`\n  ${bold(red(`EARLIEST AFFECTED ENTRY: seq ${earliest}`))}`);
    console.log(
      `  ${wrap(
        'That is the first sequence number at which verification diverges. Where ' +
          'entries were deleted outright, the missing ones sit immediately before it.'
      )}`
    );
    if (earliest > (meta.firstSeq || 1)) {
      console.log(
        `\n  ${wrap(
          `Every entry before seq ${earliest} verified cleanly. Those entries are still ` +
            'cryptographically sound and still usable as evidence, and saying so is the ' +
            'useful part: a broken chain does not invalidate the whole log, only ' +
            `everything from the break onwards. From seq ${earliest} on, nothing here can ` +
            'be relied upon.'
        )}`
      );
    } else {
      console.log(
        `\n  ${wrap(
          'The very first entry checked is already affected, so no part of this log ' +
            'verifies. If it used to verify, then whatever happened reaches all the way ' +
            'back to the beginning' +
            (wrongKeySuspected ? ' - or the key changed. See the note below.' : '.')
        )}`
      );
    }
  } else if (fatal.length > 0) {
    console.log(`\n  ${bold('WHERE THE PROBLEM IS')}`);
    if (result.entries === 0) {
      console.log(
        `  ${wrap(
          'There are no entries left at all - the log is empty. If this system has ever ' +
            'been used, every record it held has been removed, and the only reason that ' +
            'is visible is that where the log should end is recorded OUTSIDE the log ' +
            'itself. An empty log cannot break its own chain.'
        )}`
      );
    } else {
      console.log(
        `  ${wrap(
          `Every entry still present verifies: seq ${meta.firstSeq} through ${meta.lastSeq} are ` +
            'individually intact, correctly chained and in order. What is in doubt is the ' +
            'ENDPOINT - whether entries have been removed from the end, or the record of ' +
            'where the log should end has itself been altered or removed.'
        )}`
      );
    }
  }

  if (wrongKeySuspected) {
    console.log(`\n  ${yellow(bold('BEFORE YOU CONCLUDE TAMPERING: CHECK THE KEY'))}`);
    console.log(
      '  EVERY entry failed, which is not what an attack looks like - an attacker\n' +
        '  removes the few entries that name them, not all of them. A wrong or rotated\n' +
        '  ENCRYPTION_KEY produces exactly this pattern, because every check here is an\n' +
        '  HMAC under that key.\n' +
        '\n' +
        '  Note in particular that scripts/rotate-key.js re-keys candidates and resumes\n' +
        '  only - it does not rewrite the audit chain. So a key rotation makes every\n' +
        '  historical entry fail these checks permanently, on a log nobody touched.\n' +
        '  Confirm the ENCRYPTION_KEY in the app vault is the one this log used\n' +
        '  before escalating.'
    );
  }

  /* --- grouped explanations --------------------------------------------- */

  const byKind = new Map();
  for (const problem of problems) {
    if (!byKind.has(problem.kind)) byKind.set(problem.kind, []);
    byKind.get(problem.kind).push(problem);
  }

  /* Anything verifyChain() grows in future that is not in KINDS must still be
   * printed. A verifier that silently drops a signal it does not recognise is the
   * worst possible failure mode for this script, so unknown kinds fall through to
   * a generic block rather than being filtered out. */
  const ordered = [
    ...KIND_ORDER.filter((kind) => byKind.has(kind)),
    ...[...byKind.keys()].filter((kind) => !KIND_ORDER.includes(kind)),
  ];

  for (const kind of ordered) {
    const group = byKind.get(kind);
    const info = KINDS[kind];
    const isWarning = group.every((p) => p.severity === 'warning');
    const label = isWarning ? yellow('WARNING') : red('FAILURE');

    console.log(`\n${dim('-'.repeat(52))}`);
    console.log(
      `  ${label}  ${bold(info ? info.title : `UNRECOGNISED PROBLEM KIND: ${kind}`)}` +
        `  ${dim(`(${kind} x${group.length})`)}`
    );

    if (!info) {
      /* No explanation available - print the raw details rather than nothing. */
      console.log(
        '\n  This kind is not described in this script, which means src/audit.js gained a\n' +
          '  check that scripts/audit-verify.js has not been taught to explain. Treat it as\n' +
          '  a failure and read src/audit.js verifyChain(). Raw detail follows.'
      );
    } else {
      console.log(`\n  ${bold('What it means')}`);
      console.log(`  ${wrap(info.meaning)}`);
      console.log(`\n  ${bold('What somebody had to do to produce it')}`);
      console.log(`  ${wrap(info.attack)}`);
      console.log(`\n  ${bold('What to do')}`);
      console.log(`  ${wrap(info.action)}`);
    }

    console.log(`\n  ${bold('Affected')}  seq ${formatSeqList(group.map((p) => p.seq))}`);
    for (const problem of group.slice(0, 8)) {
      console.log(`    ${dim(problem.seq === null ? '-' : `seq ${problem.seq}`)}  ${problem.detail}`);
    }
    if (group.length > 8) {
      console.log(dim(`    ... and ${group.length - 8} more of the same kind`));
    }
  }

  /* --- what to do now --------------------------------------------------- */

  if (fatal.length > 0) {
    console.log(`\n${dim('-'.repeat(52))}`);
    console.log(`\n  ${bold('NEXT STEPS')}\n`);
    console.log(
      '  1. PRESERVE THE EVIDENCE FIRST. Copy audit_log, audit_chain_head and\n' +
        `     ${HEAD_FILE_RELATIVE} somewhere the suspected account cannot reach, before\n` +
        '     anything else. Later appends do not erase the break, but a well-meaning\n' +
        '     "repair" would.'
    );
    console.log(
      '\n  2. WORK OUT WHO COULD HAVE DONE IT. The web application account has no\n' +
        '     DELETE, no TRUNCATE and no ALTER (db/02_least_privilege_user.sql), so this\n' +
        '     did not come through the application. It came from an account with those\n' +
        '     privileges, or from something using its credentials.'
    );
    console.log(
      '\n  3. LOOK FOR THE STATEMENT ITSELF. If MySQL\'s binary log or general log was\n' +
        '     enabled, the DELETE or UPDATE will be in it, with a timestamp and a\n' +
        '     connection. The chain tells you that something happened and where; the\n' +
        '     server logs are where you find out who.'
    );
    console.log(
      '\n  4. RESTORE FROM AN ENCRYPTED BACKUP taken before the earliest affected entry.\n' +
        '     A hash chain makes deletion visible; only a backup makes it reversible.\n' +
        '     Those are two different jobs and you need both.'
    );
    console.log(
      '\n  5. READ THE ENTRIES YOU CAN STILL TRUST. The surviving prefix is intact\n' +
        '     evidence, and the last entries before the break are usually the ones that\n' +
        '     explain why somebody wanted the rest gone.'
    );
    console.log('');
  } else {
    console.log('');
  }
}

/** Wrap a paragraph to a readable width, indented to line up under a heading. */
function wrap(text, width = 76, indent = '  ') {
  const words = String(text).split(/\s+/);
  const lines = [];
  let line = '';
  for (const word of words) {
    if (line === '') {
      line = word;
    } else if ((line + ' ' + word).length <= width) {
      line += ' ' + word;
    } else {
      lines.push(line);
      line = word;
    }
  }
  if (line) lines.push(line);
  return lines.join(`\n${indent}`);
}

/* ===========================================================================
 * --explain
 *
 * Written for the person who asked "can my DBA delete things without me
 * knowing?". Every claim below is drawn from db/05_audit_log.sql, src/audit.js
 * and src/crypto.js - this is a restatement of the reasoning already in the
 * codebase, deliberately not an extension of it.
 * ======================================================================== */

function printExplain() {
  console.log(`
${bold(cyan('What a keyed hash chain does and does not guarantee'))}
${dim('='.repeat(72))}

${bold('THE QUESTION')}

  "Can a database administrator delete or change activity records without me
  finding out?"

  The short answer: they can DELETE, and they cannot HIDE IT - provided you run
  this check, and provided they do not have ENCRYPTION_KEY.

${bold('WHY DELETION CANNOT SIMPLY BE PREVENTED')}

  It is worth being exact about this rather than hand-waving, because a great
  deal of writing about encryption implies otherwise.

  Encryption answers "must not be able to SEE". Row MACs answer "must not be able
  to CHANGE undetected". Neither answers "must not be able to DELETE", and no
  encryption scheme can. DELETE and TRUNCATE never read row contents - they act
  on the storage engine's records directly. There is no step in that operation
  where a key could be demanded, because no plaintext is ever needed. That is how
  databases work, not a gap in this implementation.

  So the goal changes from PREVENTING deletion to making deletion IMPOSSIBLE TO
  CONCEAL. That is achievable, and it is what the audit log does.

${bold('HOW THE CHAIN WORKS')}

  Every entry's hash covers the previous entry's hash:

      entry_hash[n] = HMAC(audit-chain key, entry_hash[n-1] || fields[n])

  The log is therefore a linked list sealed end to end. Remove entry 5, reorder
  two entries, or alter a single byte of one, and every hash from that point on
  stops matching. This script walks the chain and names the exact sequence number
  where reality diverges.

  There is a second, independent signal. seq is NOT an AUTO_INCREMENT column,
  deliberately: InnoDB burns auto-increment values on rollback, so such a column
  develops gaps during entirely normal operation and gaps would be worthless as
  evidence. Instead seq comes from the head row, read under a lock inside the
  appending transaction, so a rolled-back append reuses its number. The sequence
  is genuinely contiguous, and a gap is evidence.

${bold('WHY THE CHAIN IS KEYED - this is the whole point')}

  With a plain SHA-256 chain, an administrator who deleted entries 5 to 10 could
  simply RECOMPUTE the chain from entry 11 onwards. The arithmetic is public, so
  the repaired log would verify perfectly and the deletion would be invisible.

  HMAC means recomputation requires ENCRYPTION_KEY, which lives in the app vault and which
  the database does not hold. An administrator with every privilege MySQL can
  grant, but no key, can destroy this log - and cannot produce one that passes
  verification.

  Destruction is loud. Forgery is what had to be prevented.

${bold('THE ONE BLIND SPOT, AND HOW IT IS CLOSED')}

  A hash chain cannot detect TAIL TRUNCATION by itself. Delete the last fifty
  entries and what remains is internally perfect - simply shorter - because
  nothing inside the log records how long it ought to be.

  That is why the head is recorded in two places: a row in audit_chain_head, and
  a signed copy OUTSIDE the database in ${HEAD_FILE_RELATIVE}. Both are MACed
  over (seq, entry_hash) with the same key, so an administrator cannot mint a
  shorter head to match a shortened log. Delete the tail and the two disagree,
  which is what this script reports as 'tail-truncated'.

  The file is written after the transaction commits, never before, so it can only
  ever LAG reality. That lag is NOT accepted as harmless: verification reports
  'head-file-lag' as a fatal durability failure until the independently signed
  checkpoint catches up.

${bold('WHAT IT STILL DOES NOT GIVE YOU')}

  * COMPLETENESS. The chain proves the log is intact; it cannot prove a code path
    actually called the logger. Security-sensitive login, logout and code-request
    paths use audit.recordRequired() and refuse success unless both durable copies
    advance. Submission data and its audit row share one transaction; its external
    checkpoint is required before a success response. audit.record() remains a
    best-effort API only for denied observations that do not grant access or commit
    user data.

  * TRUTHFULNESS. The chain seals the bytes that were written. It has no opinion
    on whether they were correct.

  * PROTECTION AGAINST THE KEY HOLDER. Anyone with ENCRYPTION_KEY can forge the
    chain, the head row and the head file consistently. This defends against the
    adversary the requirement actually named: a database administrator. It does
    not defend against whoever controls the deployment - nothing can, and any
    design claiming otherwise is misleading you.

  * CONFIDENTIALITY OF THE SHAPE OF ACTIVITY. occurred_at, event_type, outcome
    and session_id are stored in plaintext, each for a stated reason (you must be
    able to sort by time, and a dozen distinct event types would be identified by
    frequency analysis through any blind index). So an administrator can see THAT
    a login happened and when; who, from where, and with what data are encrypted.

${bold('WHAT ACTUALLY HAS TO BE TRUE FOR THIS TO PROTECT YOU')}

  1. SOMEBODY RUNS THIS CHECK, on a schedule, and reads the result. A tamper-
     evident log that nobody verifies is just a log. Evidence that is never
     examined protects no one.

  2. ENCRYPTION_KEY IS NOT ON THE DATABASE SERVER, and not available to the
     people who administer it. The moment it is, every guarantee above collapses.

  3. THE SIGNED HEAD FILE EXISTS AND IS WATCHED. Without it, tail truncation
     cannot be detected from inside the database alone - which is why this script
     reports a missing head file at all, rather than staying quiet about a check
     it could not run.

  4. BACKUPS EXIST. This construction tells you that entries were deleted and
     which ones. It cannot bring them back. Detection and recovery are separate
     jobs.

${dim('Sources for every claim above: db/05_audit_log.sql, src/audit.js,')}
${dim('src/crypto.js (createKeyRing, auditEntryHash, signAuditHead).')}
`);
}

/* ===========================================================================
 * MAIN
 * ======================================================================== */

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.error) {
    console.error(`\n  ${red('Bad arguments')}\n  ${options.error}\n`);
    process.exitCode = 1;
    return;
  }

  if (options.help) {
    printHelp();
    return;
  }

  if (options.explain) {
    printExplain();
    return;
  }

  try {
    const result = await audit.verifyChain(options.limit ? { limit: options.limit } : {});
    const meta = await chainMetadata(options.limit);

    printSummary(result, meta, options);

    if (result.ok) {
      printVerified(result, meta, options);
      /* Warnings are still printed in full after a pass. `ok` means "no fatal
       * problem", not "nothing to tell you" - and the one warning that exists,
       * a missing head file, marks a check that could NOT run. Hiding it would
       * make a partial verification read as a complete one. */
      if (result.problems.length > 0) printProblems(result, meta, options);
    } else {
      printProblems(result, meta, options);
    }

    /* THE EXIT CODE. verifyChain() has already decided this - ok is false when
     * any problem is not marked as a warning - so we take its answer rather
     * than recounting the problems here and risking a different opinion. */
    process.exitCode = result.ok ? 0 : 1;
  } catch (err) {
    /* Translate the failures you are actually likely to hit into instructions.
     * "ER_NO_SUCH_TABLE" on its own tells an operator nothing they can act on. */
    console.error(`\n  ${red(bold('The audit log could not be verified.'))}`);
    console.error(
      `  ${dim('This is NOT a clean result. Exit code 1, same as tampering - a check that')}\n` +
        `  ${dim('could not run must never be reported as a pass.')}\n`
    );

    if (err.code === 'ECONNREFUSED') {
      console.error(`  Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
      console.error('    - Is the MySQL service running? Check services.msc for MySQL80.');
      console.error(`    - Is the port right? This project uses ${config.db.port}, not 3306.`);
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error(`  MySQL refused the login for "${config.db.user}".`);
      console.error('    Check DB_USER and DB_PASSWORD in the encrypted app vault.');
    } else if (err.code === 'ER_NO_SUCH_TABLE') {
      console.error('  The audit tables do not exist in this database.');
      console.error('    Install them with:  npm run db:setup');
      console.error('    They are created by db/05_audit_log.sql.');
    } else if (err.code === 'ER_TABLEACCESS_DENIED_ERROR' || err.code === 'ER_DBACCESS_DENIED_ERROR') {
      console.error(`  "${config.db.user}" may not read the audit tables.`);
      console.error('    Verification needs SELECT on audit_log and audit_chain_head.');
      console.error('    Run this as the admin account rather than the restricted app user.');
    } else if (/ENCRYPTION_KEY/.test(err.message)) {
      console.error(`  ${err.message}`);
      console.error(
        '\n    Every check in this script is a keyed HMAC, so without the correct key\n' +
          '    the chain cannot be verified at all - which is the intended behaviour, not\n' +
          '    a limitation. Note also that changing ENCRYPTION_KEY invalidates the whole\n' +
          '    existing chain: scripts/rotate-key.js re-keys candidates and resumes, and\n' +
          '    does not rewrite the audit log.'
      );
    } else {
      console.error(`  ${err.code || 'Error'}: ${err.message}`);
    }

    console.error('');
    process.exitCode = 1;
  } finally {
    /* Release the pool, or the process hangs with a verified log and no prompt
     * back. A scheduled task would sit there until it was killed. */
    await db.close().catch(() => {
      /* Nothing useful to do if the pool will not close, and it must not
       * overwrite the exit code that the verification itself decided. */
    });
  }
}

main();
