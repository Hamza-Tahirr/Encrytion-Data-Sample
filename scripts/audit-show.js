#!/usr/bin/env node
/**
 * scripts/audit-show.js
 * ---------------------------------------------------------------------------
 *   npm run audit:show
 *
 * Read the audit log back, DECRYPTED: who logged in, when, from where, and what
 * they did. This is the human-facing half of the audit log; `npm run audit:verify`
 * is the other half, and the two answer different questions.
 *
 * ===========================================================================
 *  WHY THIS IS A LOCAL SCRIPT AND NOT A PAGE IN THE APP
 * ===========================================================================
 * src/audit.js's read() is called from exactly one place - here - and there is
 * deliberately no HTTP route that reaches it. The audit log records which email
 * address signed in from which IP address; publishing that behind any login at all
 * would create the single most attractive page in the application. Running it as a
 * script means the data only ever appears on a terminal belonging to someone who
 * already holds ENCRYPTION_KEY, because without the key none of it decrypts.
 *
 * ===========================================================================
 *  WHAT THIS VIEW CAN AND CANNOT TELL YOU
 * ===========================================================================
 * audit.read() verifies each row's own MAC BEFORE decrypting it, and reports the
 * result per row as integrity: 'ok' or 'TAMPERED'. That is a per-ROW check. It
 * proves that the fields you are looking at have not been edited in place. It says
 * nothing whatsoever about whether a row is MISSING - a deleted entry leaves no
 * row behind to fail a MAC.
 *
 * So this script never claims the log is intact. It reports what each row says
 * about itself and points at `npm run audit:verify`, which walks the chain from
 * genesis and is the only thing that can see deletions, reordering and tail
 * truncation. A viewer that let "integrity ok" read as "the log is complete" would
 * be actively misleading, which is worse than showing nothing.
 *
 * ===========================================================================
 *  EVERY READABLE VALUE BELOW WAS DECRYPTED IN JAVASCRIPT
 * ===========================================================================
 * Same point scripts/show-data.js makes about candidates, and it bites harder here.
 * MySQL cannot sort this table by actor, cannot LIKE-match an IP address, and
 * cannot group by email - those columns hold ciphertext. Every row this script
 * reads is decrypted in the application, which is why --limit exists and defaults
 * to something modest rather than "everything".
 */

'use strict';

const config = require('../src/config');
const audit = require('../src/audit');
const db = require('../src/db');

/* ANSI colours, skipped when the output is redirected to a file - same helper
 * shape as scripts/mail-test.js. Colour is never the ONLY signal for a tampered
 * row: escape codes vanish when this is piped into a file or read by someone who
 * cannot distinguish them, so a plain '!' marker and a separate text summary carry
 * the same information. */
const tty = process.stdout.isTTY;
const bold = (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s);
const dim = (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s);
const red = (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s);
const green = (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s);
const yellow = (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s);
const cyan = (s) => (tty ? `\x1b[36m${s}\x1b[0m` : s);

/** How many entries to show when nothing is asked for. */
const DEFAULT_LIMIT = 50;

/* The widened read used by --since. See the long note above applySince() for why
 * a date filter cannot be pushed into SQL from here, and why over-reading is the
 * honest compromise rather than pretending the filter is free. */
const SINCE_SCAN_FLOOR = 500;
const SINCE_SCAN_CEILING = 5000;

/** Assumed terminal width when stdout is not a TTY (piped, or redirected). */
const ASSUMED_WIDTH = 120;

/* ===========================================================================
 * FAILING USEFULLY
 * ======================================================================== */

/**
 * Print what went wrong and what to do about it, then stop.
 *
 * Every call site passes at least one hint. An argument parser that only says
 * "invalid option" makes the user go and read the source; one that names the
 * correct form does not.
 */
function fail(message, hints = []) {
  console.error(`\n  ${red('FAILED')}  ${message}\n`);
  for (const hint of hints) console.error(`  ${hint}`);
  console.error('');
  process.exit(1);
}

/* ===========================================================================
 * TEXT SAFETY
 *
 * Values in this log are ATTACKER-INFLUENCED. user_agent is a raw HTTP header,
 * and detail can carry a filename or an address that a stranger typed into the
 * public form. They are about to be written straight to a terminal.
 *
 * Two things would go wrong without sanitising them:
 *
 *   1. A newline or a tab inside a value would break the column alignment, and a
 *      carriage return would overwrite the line already printed - so a crafted
 *      user agent could hide the row above it.
 *   2. An ESC byte would let the value paint its own colours, move the cursor, or
 *      set the window title. Terminal escape injection through log viewers is a
 *      real and recurring class of bug, and a viewer for a SECURITY log is exactly
 *      the wrong place to be relaxed about it.
 *
 * So every value is stripped of control characters before display, including in
 * --full mode. Nothing legitimate in this log contains one.
 * ======================================================================== */

function safeCell(value) {
  if (value === null || value === undefined) return '';
  // eslint-disable-next-line no-control-regex
  return String(value).replace(/[\x00-\x1f\x7f]/g, '?');
}

/** Cut a cell down to a column width, marking that it was cut. */
function truncate(text, width) {
  if (width <= 0) return '';
  if (text.length <= width) return text;
  if (width <= 3) return text.slice(0, width);
  return `${text.slice(0, width - 3)}...`;
}

/**
 * Pad a cell to its column width.
 *
 * TRAP: padding must happen BEFORE any colour is applied. An ANSI escape adds
 * characters that String.length counts but the terminal does not draw, so padding
 * a coloured string produces a table that is visibly crooked only when colour is
 * on. Every render function below therefore builds the whole plain line, pads it,
 * and colours the finished line.
 */
function pad(text, width, align) {
  return align === 'right' ? text.padStart(width) : text.padEnd(width);
}

/**
 * Render a decrypted detail object into one compact line.
 *
 * Flat "key=value" rather than JSON, because the detail blobs this app writes are
 * small and flat ({candidate_id: 7}, {attempts_left: 4}), and JSON braces and
 * quotes are half the width for no added meaning at a glance. Anything nested
 * falls back to JSON so nothing is silently dropped - --full prints the real JSON.
 */
function compactDetail(detail) {
  if (detail === null || detail === undefined) return '';
  if (typeof detail !== 'object') return String(detail);

  /* audit.read() substitutes {_undecryptable: true} when a detail blob will not
   * decrypt or will not parse. That is not an empty detail and must not look like
   * one - it means the ciphertext is damaged or was written with another key. */
  if (detail._undecryptable) return '[DETAIL WOULD NOT DECRYPT]';

  const parts = [];
  for (const [key, value] of Object.entries(detail)) {
    if (value === null) parts.push(`${key}=null`);
    else if (typeof value === 'object') parts.push(`${key}=${JSON.stringify(value)}`);
    else parts.push(`${key}=${String(value)}`);
  }
  return parts.join(' ');
}

/** Plural without a second string literal at every call site. */
function entryWord(n) {
  return n === 1 ? 'entry' : 'entries';
}

/* ===========================================================================
 * ARGUMENTS
 * ======================================================================== */

/**
 * Parse the command line.
 *
 * Both `--limit 20` and `--limit=20` are accepted. That is not indulgence: this
 * script is invoked through `npm run audit:show -- ...`, users habitually write
 * one form or the other, and a script that silently treats `--limit=20` as an
 * unknown flag and shows the default 50 would be quietly lying about what it did.
 */
function parseArgs(argv) {
  const options = {
    limit: DEFAULT_LIMIT,
    actor: null,
    eventType: null,
    since: null,
    full: false,
    sessions: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];

    let name = arg;
    let inlineValue = null;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        name = arg.slice(0, eq);
        inlineValue = arg.slice(eq + 1);
      }
    }

    /* Pulls the value for a flag, from `--flag=value` or from the next argument.
     * Refuses a value that is itself a flag, because `--actor --sessions` almost
     * certainly means the user forgot the address, and treating "--sessions" as an
     * email address would produce an empty result with no explanation. */
    const takeValue = (example) => {
      if (inlineValue !== null) return inlineValue.trim();
      i += 1;
      const next = argv[i];
      if (next === undefined || next.startsWith('--')) {
        fail(`${name} needs a value.`, [`For example:  npm run audit:show -- ${name} ${example}`]);
      }
      return next.trim();
    };

    switch (name) {
      case '--help':
      case '-h':
        options.help = true;
        break;

      case '--full':
        options.full = true;
        break;

      case '--sessions':
        options.sessions = true;
        break;

      case '--limit': {
        const raw = takeValue('200');
        const n = Number(raw);
        if (!Number.isInteger(n) || n <= 0) {
          fail(`--limit must be a positive whole number, got "${raw}".`, [
            'For example:  npm run audit:show -- --limit 200',
          ]);
        }
        options.limit = n;
        break;
      }

      case '--actor': {
        const value = takeValue('someone@example.com');
        if (value === '') {
          fail('--actor was given an empty address.', [
            'For example:  npm run audit:show -- --actor someone@example.com',
          ]);
        }
        options.actor = value;
        break;
      }

      case '--event':
        options.eventType = takeValue('login.ok');
        break;

      case '--since': {
        const value = takeValue('2026-07-01');
        options.since = validDate(value);
        break;
      }

      default:
        /* A bare argument is nearly always a filter with the flag left off, so
         * guess what was meant rather than just rejecting it. */
        if (!arg.startsWith('-') && arg.includes('@')) {
          fail(`"${arg}" is not an option.`, [
            `Did you mean:  npm run audit:show -- --actor ${arg}`,
          ]);
        }
        fail(`Unknown option "${arg}".`, ['See the options:  npm run audit:show -- --help']);
    }
  }

  return options;
}

/**
 * Validate a --since value and hand back the plain 'YYYY-MM-DD' string.
 *
 * The round-trip check is what rejects 2026-02-31: Date() would happily roll that
 * forward to 3 March and then filter from a date the user never asked for. A date
 * filter that silently means something else is worse than one that refuses.
 */
function validDate(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) {
    fail(`--since must be a date in YYYY-MM-DD form, got "${value}".`, [
      'For example:  npm run audit:show -- --since 2026-07-01',
    ]);
  }
  const [, y, m, d] = match;
  const date = new Date(Number(y), Number(m) - 1, Number(d));
  if (
    date.getFullYear() !== Number(y) ||
    date.getMonth() !== Number(m) - 1 ||
    date.getDate() !== Number(d)
  ) {
    fail(`"${value}" is not a real date.`, ['For example:  npm run audit:show -- --since 2026-07-01']);
  }
  return value;
}

function printHelp() {
  console.log(`
${bold('Read the audit log back, decrypted')}

  npm run audit:show                              the newest ${DEFAULT_LIMIT} entries
  npm run audit:show -- --limit 200               a longer window
  npm run audit:show -- --actor you@example.com   everything one person did
  npm run audit:show -- --event login.ok          one event type
  npm run audit:show -- --since 2026-07-01        on or after a date (local time)
  npm run audit:show -- --sessions                one line per login session
  npm run audit:show -- --full                    no truncation, every field

Filters combine, so this is the usual "what did they do on Monday" question:

  npm run audit:show -- --actor you@example.com --since 2026-07-27 --sessions

${bold('Event types')} ${dim('(printed from audit.EVENT, so this list cannot drift)')}
${Object.values(audit.EVENT)
  .map((type) => `  ${type}`)
  .join('\n')}

${bold('This view checks each row against its own MAC. It cannot see a missing row.')}
For deletions, reordering and tail truncation, walk the chain:

  npm run audit:verify

${dim('Output contains decrypted email and IP addresses. Treat it like the data it is.')}
`);
}

/* ===========================================================================
 * THE PRIVACY HEADER
 *
 * Loud, first, and before any data. The same instinct as the plaintext warnings
 * in scripts/decrypt-file.js: the moment a tool undoes the encryption, the
 * protection stops being technical and becomes a matter of what the operator does
 * next, so the tool has to say so out loud.
 * ======================================================================== */

function printPrivacyHeader() {
  const bar = '='.repeat(76);
  console.log('');
  console.log(yellow(bar));
  console.log(yellow(bold(' DECRYPTED AUDIT LOG - PERSONAL DATA IN PLAINTEXT')));
  console.log(yellow(bar));
  console.log(' Every readable value below was decrypted by this process. It contains email');
  console.log(' addresses and IP addresses. An IP address is personal data in its own right');
  console.log(' (GDPR Art. 4, and the CJEU Breyer judgment), and this table is precisely the');
  console.log(' record of who signed in from where.');
  console.log('');
  console.log(' Do not paste this output into a ticket, a chat message or a screenshot, and');
  console.log(' do not redirect it into a file you will forget about. MySQL holds none of');
  console.log(' this in readable form. Your terminal now does.');
  console.log(yellow(bar));
}

/* ===========================================================================
 * FILTERS
 * ======================================================================== */

/**
 * ---------------------------------------------------------------------------
 *  WHY --actor IS THE MOST INTERESTING THING THIS SCRIPT DEMONSTRATES
 * ---------------------------------------------------------------------------
 * `--actor someone@example.com` is an INDEXED EQUALITY LOOKUP ON AN ENCRYPTED
 * COLUMN, and that combination is supposed to be impossible.
 *
 * actor_ct holds AES-256-CBC ciphertext with a fresh random IV per value, so the
 * same address encrypts to different bytes every time it is written - which is
 * exactly what stops a DBA seeing that two entries concern the same person. The
 * direct consequence is that `WHERE actor_ct = ?` can never match: you cannot
 * reproduce the ciphertext without knowing which random IV was used.
 *
 * The blind index is the way out. audit_log carries a second column,
 * actor_blind_index, holding HMAC-SHA256(blind-index sub-key, normalised address).
 * It is deterministic, so the same address always produces the same 64 hex
 * characters, so it can be indexed (idx_audit_actor) and compared with `=`.
 * audit.read() computes that value from the address passed here, and MySQL
 * receives only the HMAC - never the address.
 *
 * What that buys, concretely: "everything this person ever did" is one index seek,
 * and no row outside the match is ever decrypted. Without the blind index the only
 * way to answer this question would be to SELECT the entire table and decrypt
 * every actor in JavaScript to see which ones matched.
 *
 * What it costs, stated honestly: equality leaks. Anyone with the database can see
 * that these forty entries share one actor, without knowing who that is. That is
 * the unavoidable price of making an encrypted column searchable - see the long
 * note on blindIndex() in src/crypto.js.
 *
 * Note also that it is an EXACT match on the whole address, not a substring
 * search. LIKE '%@example.com' is not available here and never will be: a keyed
 * hash of a full address tells you nothing about its parts. Domain-wide questions
 * would need a second blind index over the domain alone.
 * ---------------------------------------------------------------------------
 */

/**
 * ---------------------------------------------------------------------------
 *  WHY --since IS FILTERED IN JAVASCRIPT, AND WHAT THAT COSTS
 * ---------------------------------------------------------------------------
 * audit.read() takes {limit, actor, eventType}. It does not take a date, so
 * --since cannot be pushed into the SQL from here. It is applied to the rows that
 * came back, in JavaScript. Saying so plainly matters more than hiding it, because
 * the behaviour is observably different from a WHERE clause.
 *
 * The irony is that occurred_at is one of the few columns deliberately left
 * UNENCRYPTED so that it CAN be range-filtered in SQL, and idx_audit_occurred_at
 * exists for exactly that - see db/05_audit_log.sql. The limitation is this
 * script's read path, not the schema.
 *
 * So why not write a SELECT here instead? Because audit.read() is the only code
 * that verifies a row's MAC before decrypting it, and it does so using
 * canonicalParts() for the field order. A viewer with its own query would have to
 * re-implement both, and the failure mode of getting the field order subtly wrong
 * is a viewer that reports TAMPERED on a log nobody has touched - which teaches
 * the reader to ignore the alarm and destroys the value of the whole mechanism.
 * One verified read path is worth far more than an indexed date filter in a local
 * tool.
 *
 * The cost, and the mitigation: because rows arrive newest-first and are then
 * discarded by date, a plain `--limit 50 --since <old date>` could easily show
 * three entries and look as though nothing happened. So when --since is given the
 * read is WIDENED (see SINCE_SCAN_FLOOR/CEILING) and the result trimmed back to
 * --limit afterwards. When the widened read is itself exhausted while still inside
 * the requested window, that is reported rather than passed off as the whole
 * picture.
 * ---------------------------------------------------------------------------
 */
function onOrAfter(entry, since) {
  /* String comparison, not Date arithmetic. occurredAt is a fixed-width local-time
   * 'YYYY-MM-DD HH:mm:ss.SSS' from audit.formatDateTime3(), and --since is a
   * validated 'YYYY-MM-DD', so comparing the first ten characters lexicographically
   * is exact. Parsing both into Date objects would introduce a timezone question
   * that does not need answering and could shift a boundary entry by hours. */
  return entry.occurredAt.slice(0, 10) >= since;
}

/* ===========================================================================
 * THE DEFAULT TABLE
 * ======================================================================== */

/**
 * Column definitions for the newest-first table.
 *
 * `user agent` is last and shrinkable on purpose. It is 100-200 characters of
 * browser boilerplate, it is rarely the point, and it is the one field that would
 * otherwise push everything useful off the right-hand edge. Being last means that
 * when the terminal is narrow it is the only column that suffers, and --full still
 * shows it in full.
 */
const COLUMNS = [
  { key: 'flag', label: '', align: 'left', max: 1 },
  { key: 'seq', label: 'seq', align: 'right', max: 9 },
  { key: 'when', label: 'when', align: 'left', max: 19 },
  { key: 'event', label: 'event', align: 'left', max: 24 },
  { key: 'outcome', label: 'outcome', align: 'left', max: 7 },
  { key: 'actor', label: 'actor', align: 'left', max: 30 },
  { key: 'ip', label: 'ip', align: 'left', max: 20 },
  { key: 'detail', label: 'detail', align: 'left', max: 40, floor: 12 },
  { key: 'ua', label: 'user agent', align: 'left', max: 22, floor: 10, droppable: true },
];

const COLUMN_GAP = 2;

/** Widest value in one column, without spreading a huge array into Math.max. */
function widestValue(cells, key, label) {
  let widest = label.length;
  for (const cell of cells) {
    if (cell[key].length > widest) widest = cell[key].length;
  }
  return widest;
}

function renderTable(entries) {
  const cells = entries.map((entry) => ({
    /* A plain '!' as well as the red colouring, so the marker survives being piped
     * to a file where escape codes are stripped. */
    flag: entry.integrity === 'ok' ? '' : '!',
    seq: String(entry.seq),
    // Seconds kept, milliseconds dropped. Two logins in the same second is normal
    // (which is why the column is DATETIME(3) at all), so --full keeps the ms.
    when: entry.occurredAt.slice(0, 19),
    event: safeCell(entry.eventType),
    outcome: safeCell(entry.outcome),
    actor: safeCell(entry.actor) || '-',
    ip: safeCell(entry.ip) || '-',
    detail: safeCell(compactDetail(entry.detail)) || '-',
    ua: safeCell(entry.userAgent) || '-',
  }));

  const width = {};
  for (const column of COLUMNS) {
    width[column.key] = Math.min(widestValue(cells, column.key, column.label), column.max);
  }

  /* Fit the line to the terminal. process.stdout.columns is undefined when stdout
   * is redirected, so assume a sensible width rather than producing one enormous
   * line in a file. */
  const terminalWidth = process.stdout.columns || ASSUMED_WIDTH;
  let visible = COLUMNS.slice();
  const lineWidth = () =>
    visible.reduce((sum, column) => sum + width[column.key], 0) +
    COLUMN_GAP * (visible.length - 1);

  let uaDropped = false;
  let over = lineWidth() - terminalWidth;
  if (over > 0) {
    /* Shrink the user agent first, then drop it outright, then take from detail -
     * strictly in order of how little each is missed. seq, time, event, actor and
     * ip are never touched: they are the answer to the question being asked. */
    const shrink = (key, floor) => {
      const take = Math.min(width[key] - floor, over);
      if (take > 0) {
        width[key] -= take;
        over -= take;
      }
    };
    shrink('ua', 10);
    if (over > 0) {
      over -= width.ua + COLUMN_GAP;
      visible = visible.filter((column) => column.key !== 'ua');
      uaDropped = true;
    }
    if (over > 0) shrink('detail', 12);
  }

  const header = visible.map((c) => pad(c.label, width[c.key], c.align)).join(' '.repeat(COLUMN_GAP));
  const rule = visible.map((c) => '-'.repeat(width[c.key])).join(' '.repeat(COLUMN_GAP));

  console.log('');
  console.log(`  ${bold(header)}`);
  console.log(`  ${dim(rule)}`);

  for (const cell of cells) {
    const line = visible
      .map((c) => pad(truncate(cell[c.key], width[c.key]), width[c.key], c.align))
      .join(' '.repeat(COLUMN_GAP));
    // Colour the finished, already-padded line - see pad().
    console.log(`  ${cell.flag === '!' ? red(bold(line)) : line}`);
  }

  if (uaDropped) {
    console.log('');
    console.log(dim('  (user agent column omitted - terminal too narrow. Use --full to see it.)'));
  }
}

/* ===========================================================================
 * --full
 * ======================================================================== */

/**
 * One stanza per entry, nothing truncated.
 *
 * Deliberately not a table. A complete user agent is 100-200 characters and a
 * detail blob can be longer, so no column layout can hold them; a table that
 * "shows everything" by wrapping mid-value is less readable than a list, not more.
 */
function renderFull(entries) {
  for (const entry of entries) {
    const damaged = entry.integrity !== 'ok';
    const heading =
      `seq ${entry.seq}   ${entry.occurredAt}   ` +
      `${safeCell(entry.eventType)}   ${safeCell(entry.outcome)}`;

    console.log('');
    console.log(`  ${damaged ? red(bold(`! ${heading}`)) : bold(heading)}`);
    console.log(`    actor       ${safeCell(entry.actor) || dim('(none)')}`);
    console.log(`    ip          ${safeCell(entry.ip) || dim('(none)')}`);
    console.log(`    session     ${safeCell(entry.sessionId) || dim('(none - no session yet)')}`);
    console.log(`    user agent  ${safeCell(entry.userAgent) || dim('(none)')}`);
    console.log(
      `    detail      ${
        entry.detail === null || entry.detail === undefined
          ? dim('(none)')
          : safeCell(JSON.stringify(entry.detail))
      }`
    );
    console.log(
      `    integrity   ${damaged ? red(bold('TAMPERED - row MAC does not verify')) : green('ok')}` +
        dim('   (this row only - see npm run audit:verify)')
    );
  }
}

/* ===========================================================================
 * --sessions
 *
 * The view that makes the log useful rather than a wall of rows: one line per
 * login session instead of one line per event.
 *
 * session_id is the `jti` from the signed session cookie - 16 random hex
 * characters, unique per successful login, and left unencrypted precisely so that
 * this grouping is possible (db/05_audit_log.sql sets out the reasoning). It is
 * not personal data on its own; it becomes meaningful only once joined to the
 * encrypted actor, which is what this script does in memory.
 * ======================================================================== */

const NO_SESSION = '(no session)';

function renderSessions(entries) {
  const groups = new Map();

  /* Entries arrive newest-first. Track the extremes explicitly rather than relying
   * on arrival order, so this stays correct if the read order ever changes. */
  for (const entry of entries) {
    const id = entry.sessionId || NO_SESSION;
    let group = groups.get(id);
    if (!group) {
      group = {
        id,
        firstSeq: entry.seq,
        lastSeq: entry.seq,
        startedAt: entry.occurredAt,
        lastEvent: entry.eventType,
        actors: new Set(),
        ips: new Set(),
        actions: 0,
        tampered: 0,
      };
      groups.set(id, group);
    }

    group.actions += 1;
    if (entry.integrity !== 'ok') group.tampered += 1;
    if (entry.actor) group.actors.add(entry.actor);
    if (entry.ip) group.ips.add(entry.ip);

    if (entry.seq <= group.firstSeq) {
      group.firstSeq = entry.seq;
      group.startedAt = entry.occurredAt;
    }
    if (entry.seq >= group.lastSeq) {
      group.lastSeq = entry.seq;
      group.lastEvent = entry.eventType;
    }
  }

  /* Newest session first, matching the default view. The (no session) bucket sorts
   * with the rest by its newest entry rather than being pinned anywhere. */
  const sessions = [...groups.values()].sort((a, b) => b.lastSeq - a.lastSeq);

  /** One address, or a count - see the note below the table. */
  const describeSet = (set, noun) => {
    if (set.size === 0) return '-';
    if (set.size === 1) return safeCell([...set][0]);
    return `${set.size} ${noun}`;
  };

  const rows = sessions.map((session) => ({
    flag: session.tampered > 0 ? '!' : '',
    session: session.id === NO_SESSION ? NO_SESSION : safeCell(session.id),
    started: session.startedAt.slice(0, 19),
    actor: describeSet(session.actors, 'addresses'),
    ip: describeSet(session.ips, 'addresses'),
    actions: String(session.actions),
    last: safeCell(session.lastEvent),
  }));

  const columns = [
    { key: 'flag', label: '', align: 'left' },
    { key: 'session', label: 'session', align: 'left' },
    { key: 'started', label: 'started', align: 'left' },
    { key: 'actor', label: 'actor', align: 'left' },
    { key: 'ip', label: 'ip', align: 'left' },
    { key: 'actions', label: 'actions', align: 'right' },
    { key: 'last', label: 'last event', align: 'left' },
  ];

  const width = {};
  for (const column of columns) {
    width[column.key] = widestValue(rows, column.key, column.label);
  }

  const gap = ' '.repeat(COLUMN_GAP);
  console.log('');
  console.log(`  ${bold(columns.map((c) => pad(c.label, width[c.key], c.align)).join(gap))}`);
  console.log(`  ${dim(columns.map((c) => '-'.repeat(width[c.key])).join(gap))}`);

  for (const row of rows) {
    const line = columns.map((c) => pad(row[c.key], width[c.key], c.align)).join(gap);
    console.log(`  ${row.flag === '!' ? red(bold(line)) : line}`);
  }

  console.log('');
  console.log(
    dim(
      `  ${sessions.length} session${sessions.length === 1 ? '' : 's'} in this window. ` +
        'Action counts are counts WITHIN the window read, not lifetime totals -'
    )
  );
  console.log(dim('  raise --limit to widen it, or narrow it with --actor and --since.'));

  if (groups.has(NO_SESSION)) {
    /* Worth spelling out, because it is the most operationally interesting group:
     * it is where every failed login lives. */
    console.log('');
    console.log(dim(`  ${NO_SESSION} holds events from before a session existed - a code being`));
    console.log(dim('  requested, a wrong code, a denied address. A login that never succeeded'));
    console.log(dim('  produces entries here and nowhere else, so it is the group to read first'));
    console.log(dim('  when you are looking for attempts rather than activity.'));
  }

  const multiIp = sessions.filter((s) => s.ips.size > 1);
  if (multiIp.length > 0) {
    console.log('');
    console.log(
      yellow(
        `  ${multiIp.length} session${multiIp.length === 1 ? '' : 's'} used more than one IP address.`
      )
    );
    console.log(
      '  That happens innocently - a phone moving between wifi and mobile data - but it is'
    );
    console.log('  also what a stolen session cookie replayed from elsewhere looks like. Inspect');
    console.log(`  one with:  npm run audit:show -- --full --limit ${Math.max(entries.length, 50)}`);
  }
}

/* ===========================================================================
 * INTEGRITY REPORTING
 * ======================================================================== */

/**
 * Report what the row MACs said, and refuse to overstate it.
 *
 * WHY A TAMPERED ROW GETS THIS MUCH NOISE. The row is still displayed - hiding it
 * would destroy evidence - but every value on that line was decrypted from bytes
 * that failed their MAC, which means the row was written or edited by something
 * that is not this application. The email address, the IP address and the detail
 * on that line are therefore CLAIMS, not facts, and a viewer that presents them in
 * the same weight and colour as verified rows is doing the attacker's formatting
 * for them. Someone skim-reading a hundred lines has to be unable to miss it.
 *
 * WHY IT ALWAYS POINTS AT audit:verify. A row MAC is per row. It cannot detect a
 * DELETED entry, a REORDERED pair, or a truncated tail, because none of those
 * leave a row behind to fail a check. Only the chain walk in audit.verifyChain()
 * sees those. So "no tampering found here" is a much smaller statement than "the
 * log is intact", and this script says the smaller thing.
 */
function reportIntegrity(entries) {
  const tampered = entries.filter((entry) => entry.integrity !== 'ok');

  console.log('');
  if (tampered.length === 0) {
    console.log(
      dim(
        `  Row integrity: all ${entries.length} ${entryWord(entries.length)} verified their own MAC.`
      )
    );
    console.log(
      dim('  That is a per-row check. It cannot see an entry that has been DELETED, moved,')
    );
    console.log(dim('  or truncated from the end - only the chain walk can:'));
    console.log(`  ${dim('npm run audit:verify')}`);
    return;
  }

  const bar = '*'.repeat(76);
  console.log(red(bold(bar)));
  console.log(
    red(bold(` ${tampered.length} ${entryWord(tampered.length).toUpperCase()} FAILED THEIR ROW MAC`))
  );
  console.log(red(bold(bar)));
  console.log(red(`  Affected seq: ${tampered.map((entry) => entry.seq).join(', ')}`));
  console.log('');
  console.log('  These rows were written or altered by something that is not this application,');
  console.log('  and only the key can produce a MAC that verifies - so this was not done with');
  console.log('  the key. Everything shown above for those rows is what the bytes decrypt to,');
  console.log('  not what happened. Do not quote any of it as fact.');
  console.log('');
  console.log(`  ${bold('Get the chain-level picture now:')}  npm run audit:verify`);
  console.log('  That is the only check that also finds DELETED, reordered and truncated');
  console.log('  entries, and it names the exact sequence number where the log diverges.');
  console.log(red(bold(bar)));
}

/* ===========================================================================
 * THE EMPTY CASES
 *
 * Both exit 0. An empty log is not an error - on a fresh installation it is the
 * expected state, and a non-zero exit would make it look like a fault and would
 * break any script that runs this.
 * ======================================================================== */

async function reportEmpty(options) {
  const filtered = Boolean(options.actor || options.eventType || options.since);

  /* Distinguish "nothing has ever been logged" from "your filter matched nothing".
   * They need completely different advice, and guessing wrong sends the user to
   * fix the wrong thing. One extra single-row read settles it. */
  const probe = filtered ? await audit.read({ limit: 1 }) : [];

  console.log('');
  if (filtered && probe.length > 0) {
    console.log(`  ${bold('No entries match these filters.')}`);
    console.log(`  The log itself is not empty - its newest entry is seq ${probe[0].seq}.`);
    console.log('');
    if (options.actor) {
      console.log(`  --actor is an EXACT match on the whole address, not a substring search, and`);
      console.log('  it is compared as a keyed hash - so a different address, or a different');
      console.log('  domain, matches nothing at all. There is no way to search for part of one.');
    }
    if (options.eventType) {
      console.log(`  --event ${options.eventType} must match the stored event_type exactly.`);
    }
    if (options.since) {
      console.log(`  --since ${options.since} discards everything older, in local time.`);
    }
    console.log('');
    console.log(`  Start from everything and narrow down:  npm run audit:show -- --limit 100`);
    return;
  }

  console.log(`  ${bold('The audit log is empty.')} Nothing has been recorded yet.`);
  console.log('');
  console.log('  Entries appear when the application does something worth recording:');
  console.log('');
  console.log(`    ${cyan('npm start')}, then request a login code   -> login.code_requested`);
  console.log('    enter the code, right or wrong             -> login.ok / login.bad_code');
  console.log('    submit a CV through the form               -> submission.created');
  console.log('');
  console.log('  A submission writes its audit entry inside the SAME transaction as the');
  console.log('  submission itself, so the two cannot come apart: if the entry cannot be');
  console.log('  written, the submission rolls back with it.');
  console.log('');
  console.log(
    `  ${dim('npm run db:seed inserts candidate rows directly rather than through the')}`
  );
  console.log(`  ${dim('application, so it deliberately writes nothing here.')}`);
  console.log('');
  console.log(`  Confirm the table and the chain head exist:  ${cyan('npm run audit:verify')}`);
}

/* ===========================================================================
 * MAIN
 * ======================================================================== */

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.help) {
    printHelp();
    return;
  }

  /* Fail early and clearly rather than deep inside HMAC code. With
   * ENCRYPTION_ENABLED=false, config.encryption.keys is null and src/audit.js
   * captured that null at load time, so the first MAC computation would throw
   * something about an invalid key type and name no cause. */
  if (!config.encryption.enabled || !config.encryption.keys) {
    fail('ENCRYPTION_ENABLED is false in the app vault, so there is no key ring to read with.', [
      'The audit log is encrypted and MACed regardless of that setting - the flag',
      'exists only for scripts/migrate-encrypt.js. Set ENCRYPTION_ENABLED=true.',
    ]);
  }

  if (options.sessions && options.full) {
    console.log(dim('\n  (--full has no effect with --sessions: the session view is a summary.)'));
  }

  printPrivacyHeader();

  /* Widen the read when --since is in play, then trim afterwards. See the long
   * note above onOrAfter(). Never below --limit: a user who asks for 10,000 rows
   * and a date must still get their 10,000-row scan. */
  const readLimit = options.since
    ? Math.max(
        options.limit,
        Math.min(Math.max(options.limit * 20, SINCE_SCAN_FLOOR), SINCE_SCAN_CEILING)
      )
    : options.limit;

  const all = await audit.read({
    limit: readLimit,
    actor: options.actor,
    eventType: options.eventType,
  });

  /* Warn when an unfamiliar --event value came back empty-handed, rather than
   * refusing it up front. EVENT is the CURRENT closed set; the log may legitimately
   * hold types written by an older version of the app, and a viewer that refuses to
   * show data which exists is worse than one that explains an empty result. */
  if (options.eventType && !Object.values(audit.EVENT).includes(options.eventType)) {
    console.log('');
    console.log(
      yellow(`  Note: "${options.eventType}" is not one of the current audit.EVENT values.`)
    );
    console.log(
      dim('  It will still match if an older version of the app wrote that type. See --help.')
    );
  }

  let entries = all;
  let scanExhausted = false;

  if (options.since) {
    /* If the widened read filled up AND its oldest row is still inside the window,
     * there are older matching entries we never looked at. Say so - a view that
     * quietly stops at an arbitrary boundary is how people conclude that nothing
     * happened before Tuesday. */
    scanExhausted =
      all.length === readLimit && all.length > 0 && onOrAfter(all[all.length - 1], options.since);
    entries = all.filter((entry) => onOrAfter(entry, options.since));
  }

  const matched = entries.length;
  entries = entries.slice(0, options.limit);

  if (entries.length === 0) {
    await reportEmpty(options);
    console.log('');
    return;
  }

  /* What this window actually is, before showing it. The filters are echoed
   * because a table of 3 rows means something very different depending on them. */
  const filters = [];
  if (options.actor) filters.push(`actor=${safeCell(options.actor)}`);
  if (options.eventType) filters.push(`event=${safeCell(options.eventType)}`);
  if (options.since) filters.push(`since=${options.since}`);

  console.log('');
  console.log(
    `  ${bold(String(entries.length))} ${entryWord(entries.length)}, newest first` +
      (filters.length ? `   ${dim(`filters: ${filters.join('  ')}`)}` : '') +
      `   ${dim(`seq ${entries[entries.length - 1].seq}-${entries[0].seq}`)}`
  );

  if (matched > entries.length) {
    console.log(
      dim(`  ${matched} matched; showing the newest ${entries.length}. Raise --limit for more.`)
    );
  }
  if (scanExhausted) {
    console.log(
      yellow(
        `  The scan stopped after ${readLimit} rows and was still inside --since ${options.since},`
      )
    );
    console.log(
      yellow(`  so older matching entries exist beyond it. Raise --limit to reach them.`)
    );
  }

  if (options.sessions) renderSessions(entries);
  else if (options.full) renderFull(entries);
  else renderTable(entries);

  reportIntegrity(entries);

  console.log('');
  console.log(dim('  The same rows as MySQL really stores them : npm run db:raw'));
  console.log(dim('  Chain integrity, deletions, truncation    : npm run audit:verify'));
  console.log(dim('  Everything above was decrypted locally. There is no HTTP route that can'));
  console.log(dim('  produce this view, deliberately - see the note at the top of src/audit.js.'));
  console.log('');
}

main()
  .catch((err) => {
    console.error(`\n  ${red('Could not read the audit log:')} ${err.code || ''} ${err.message}\n`);

    /* Translate the failures you will actually hit into instructions, the way
     * scripts/setup-db.js does. "ER_NO_SUCH_TABLE" on its own tells a user nothing
     * they can act on. */
    if (err.code === 'ECONNREFUSED') {
      console.error(`  Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
      console.error('  Is the service running? Check the port - this project uses 3307, not 3306.');
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error(`  MySQL refused the login for "${config.db.user}". Check DB_USER and`);
      console.error('  DB_PASSWORD in the encrypted app vault.');
    } else if (err.code === 'ER_NO_SUCH_TABLE') {
      console.error('  The audit_log table does not exist. Install the audit schema:');
      console.error('    npm run db:setup');
      console.error('  (db/05_audit_log.sql creates audit_log and audit_chain_head.)');
    } else if (/ENCRYPTION_KEY/.test(err.message)) {
      console.error('  The encryption key is missing or malformed in the encrypted app vault.');
    } else if (/Decryption failed/.test(err.message)) {
      /* A real trap worth naming: audit.read() decrypts every row it reads and does
       * not swallow a failure, so ONE damaged row stops the whole view rather than
       * appearing as a single TAMPERED line. */
      console.error('  Either ENCRYPTION_KEY no longer matches this data, or a row has been');
      console.error('  altered in the database. Every row read is decrypted, so one damaged');
      console.error('  row stops the entire view instead of showing as one bad line.');
      console.error('');
      console.error('  Narrow it down:  npm run audit:show -- --limit 5');
      console.error('  Then locate it:  npm run audit:verify');
    }
    console.error('');
    process.exit(1);
  })
  .finally(async () => {
    /* Close the pool or the process hangs. src/db.js opens a keep-alive pool at
     * require time, and an idle connection keeps the event loop alive - so a script
     * that finishes its work still never exits. */
    try {
      await db.close();
    } catch {
      /* Nothing useful to do about a failed close in a read-only script. */
    }
  });
