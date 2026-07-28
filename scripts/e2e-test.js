/**
 * scripts/e2e-test.js
 * ---------------------------------------------------------------------------
 * End-to-end tests: they drive the REAL running server, hitting the REAL MySQL
 * database, with real files. Nothing is mocked.
 *
 *   1. Terminal 1:  npm start
 *   2. Terminal 2:  npm run test:e2e
 *
 * The submission rate limit will block this suite at its default of 10. Raise it
 * for the test run:
 *
 *   PowerShell:  $env:RATE_LIMIT_MAX=500; npm start
 *   CMD:         set RATE_LIMIT_MAX=500 && npm start
 *
 * WHAT IS TESTED, AND WHY EACH ONE MATTERS
 *   Every "should be rejected" case below is a real vulnerability or data-quality
 *   bug that this app would have if the check were missing. A test that only
 *   ever tries valid input tells you almost nothing - the interesting question is
 *   always what happens when someone sends something they should not.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');
const config = require('../src/config');
const { getAll: getAllConfigValues } = require('../src/config-source');
const cryptoModule = require('../src/crypto');
const authModule = require('../src/auth');
const mailer = require('../src/mailer');
const { loadAdminCredentials } = require('./lib/admin-db');
const { execConfiguredNode } = require('./lib/configured-child');

const BASE_URL = `http://localhost:${config.port}`;
const FIXTURES = path.join(config.projectRoot, 'test-fixtures');
const keys = config.encryption.keys;

/* Every test email uses this prefix so the cleanup step can find and remove
 * exactly our rows and nothing else. Never write a test that deletes
 * indiscriminately - one day it will run against real data. */
const TEST_PREFIX = 'e2etest';
const email = (name) => `${TEST_PREFIX}.${name}@example.com`;

const results = { passed: 0, failed: 0, failures: [] };
let db = null;

/* ===========================================================================
 * Tiny test harness
 * ======================================================================== */

const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

function section(title) {
  console.log(`\n${BOLD}--- ${title} ---${RESET}`);
}

async function test(description, fn) {
  try {
    await fn();
    results.passed += 1;
    console.log(`  ${GREEN}PASS${RESET}  ${description}`);
  } catch (err) {
    results.failed += 1;
    results.failures.push({ description, message: err.message });
    console.log(`  ${RED}FAIL${RESET}  ${description}`);
    console.log(`        ${RED}${err.message}${RESET}`);
  }
}

/** Assert helper that reports what it expected AND what it got. */
function assertEqual(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

function assertTrue(condition, label) {
  if (!condition) throw new Error(label);
}

function assertContains(haystack, needle, label) {
  if (!String(haystack).includes(needle)) {
    throw new Error(`${label}: expected to find "${needle}" in "${String(haystack).slice(0, 200)}"`);
  }
}

/* ===========================================================================
 * Request helpers
 * ======================================================================== */

/**
 * POST a submission as real multipart/form-data.
 *
 * Node 18+ ships fetch, FormData, Blob and File as globals, so no axios or
 * form-data package is needed. Passing a FormData object as the body makes the
 * runtime set the Content-Type header, boundary included - which is why we must
 * NOT set that header ourselves.
 */
async function submit({ firstName, lastName, email: emailValue, fixture, filename, cookie }) {
  const form = new FormData();
  if (firstName !== undefined) form.append('firstName', firstName);
  if (lastName !== undefined) form.append('lastName', lastName);
  if (emailValue !== undefined) form.append('email', emailValue);

  if (fixture) {
    const bytes = await fsp.readFile(path.join(FIXTURES, fixture));
    // A Blob with no declared type mimics a browser that sends
    // application/octet-stream. The server must decide from the bytes, not from
    // this value - so leaving it vague is the more honest test.
    form.append('resume', new Blob([bytes]), filename || fixture);
  }

  /* The submission endpoint is now behind the login gate, so every request needs
   * a session. `cookie: null` lets a test deliberately send none, which is how
   * the "requires login" cases are written. */
  const headers = {};
  const cookieValue = cookie === undefined ? sessionCookie() : cookie;
  if (cookieValue) headers.Cookie = cookieValue;

  const response = await fetch(`${BASE_URL}/api/submissions`, {
    method: 'POST',
    headers,
    body: form,
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* leave null; the caller asserts on status */
  }
  return { status: response.status, body: json, raw: text };
}

/**
 * The email the server is configured to authorise.
 *
 * Note the test does not read this from config - it CANNOT, because the app vault stores
 * only an HMAC of it. That is the feature working as intended: even the test
 * suite has no way to recover the address from the configuration. It is written
 * here because the test needs to know what to sign a session for.
 */
const ALLOWED_EMAIL = config.test.allowedEmail || '';

if (!ALLOWED_EMAIL || !ALLOWED_EMAIL.includes('@')) {
  console.error(
    '\nTEST_ALLOWED_EMAIL is not set in the encrypted app vault.\n' +
      'The suite needs it to mint a session for an authorised account, and it\n' +
      'cannot derive it - AUTHORIZED_USERS holds a one-way HMAC.\n' +
      '\n  Add it to the test vault configuration before running this live suite.\n'
  );
  process.exit(1);
}

/**
 * Mint a valid session cookie.
 *
 * The suite used to send an HTTP Basic header. That is gone - the admin area now
 * requires a login session, and there is no password to send.
 *
 * So the test signs its own session token with the same key the server verifies
 * with. This is legitimate rather than a backdoor: the test process has the unlocked app scope, so
 * it has the key, so it can do anything the server can. It is exercising the real
 * verification path with a real token, not bypassing it - and it means the tests
 * need neither a browser nor a real email inbox.
 */
function sessionCookie(email = ALLOWED_EMAIL, overrides = {}) {
  const token = cryptoModule.signSession(
    keys,
    { email, name: 'Test Runner', sub: 'test-sub', purpose: 'admin-session', ...overrides.claims },
    overrides.ttlSeconds ?? 3600,
    overrides.epoch ?? config.session.epoch
  );
  return `${authModule.SESSION_COOKIE}=${token}`;
}

/* NOTE: there is no `adminGet` helper any more.
 *
 * It existed to call the admin dashboard's endpoints, and those have been deleted
 * along with the dashboard. Section 6 asserts that every one of them now returns
 * 404, using plain fetch - deliberately, so the tests contain no helper that
 * makes an admin call look routine. */

/* ===========================================================================
 * Setup / teardown
 * ======================================================================== */

async function connectDb() {
  /* The server under test still connects as restricted cv_app. This separate
   * test-runner connection needs DELETE for scoped cleanup and ALTER/inspection
   * privileges for destructive constraint tests, so it comes from the admin vault and
   * never from the web config. */
  const admin = loadAdminCredentials({ purpose: 'The end-to-end test runner' });
  db = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    database: config.db.database,
  });
}

/** Decrypt a candidate row's email. Used all over this suite. */
function emailOf(row) {
  return cryptoModule.decryptField(keys, row.email_ct, row.email_iv);
}

/** Fetch one candidate by id with its PII decrypted. */
async function fetchCandidate(id) {
  const [rows] = await db.execute(
    `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
            email_ct, email_iv, email_blind_index, row_mac, created_at, updated_at
       FROM candidates WHERE id = ?`,
    [id]
  );
  if (rows.length === 0) return null;
  const r = rows[0];
  return {
    raw: r,
    id: r.id,
    firstName: cryptoModule.decryptField(keys, r.first_name_ct, r.first_name_iv),
    lastName: cryptoModule.decryptField(keys, r.last_name_ct, r.last_name_iv),
    email: emailOf(r),
    blindIndex: r.email_blind_index,
    rowMac: r.row_mac,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

/**
 * The ids of every candidate this suite created.
 *
 * Needed because `WHERE email LIKE 'e2etest.%'` is no longer possible - see the
 * note on cleanup() below.
 */
async function testCandidateIds() {
  const [all] = await db.query('SELECT id, email_ct, email_iv FROM candidates');
  const ids = all
    .filter((row) => {
      try {
        return emailOf(row).startsWith(`${TEST_PREFIX}.`);
      } catch {
        return false;
      }
    })
    .map((row) => row.id);

  /* Fail with a clear message rather than returning an empty array.
   *
   * `WHERE id IN (?)` with an empty array expands to `IN ()`, which is a MySQL
   * syntax error - and that error then appears in whichever test happened to call
   * this, pointing at SQL rather than at the real cause. When this list is empty
   * it means an earlier test never created its data, and saying so directly saves
   * a long detour. */
  if (ids.length === 0) {
    throw new Error(
      'No test candidates exist. An earlier submission test must have failed - ' +
        'check whether test-fixtures/ is populated (npm run fixtures).'
    );
  }
  return ids;
}

/**
 * Fetch a candidate's raw columns WITHOUT decrypting anything.
 *
 * fetchCandidate() decrypts every field, so it throws the moment any one of them
 * is corrupt - which makes it useless for testing corruption. This returns the
 * stored bytes so a test can verify the MAC first and decide for itself whether to
 * attempt decryption.
 *
 * That ordering is the same one the real code follows: verify, then decrypt. A
 * helper that decrypts eagerly cannot express it.
 */
async function fetchCandidateRaw(id) {
  const [rows] = await db.execute(
    `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
            email_ct, email_iv, email_blind_index, row_mac
       FROM candidates WHERE id = ?`,
    [id]
  );
  return rows[0] || null;
}

/** Recompute a candidate row MAC. Must match src/routes/submissions.js. */
function candidateRowMac(row) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    row.email_blind_index,
    row.first_name_iv, row.first_name_ct,
    row.last_name_iv, row.last_name_ct,
    row.email_iv, row.email_ct,
  ]);
}

/**
 * Remove only the rows this suite created.
 *
 * NOTE HOW THIS CHANGED once emails were encrypted. The old version could do
 *
 *     DELETE FROM candidates WHERE email LIKE 'e2etest.%'
 *
 * which is now impossible - there is no `email` column, and a LIKE against
 * ciphertext matches nothing. So we fetch every row, decrypt each email, and
 * select the ones belonging to us by id.
 *
 * That is a fair illustration of the real cost of encryption: an operation that
 * was one indexed SQL statement becomes a full scan plus a decryption per row.
 * Fine for a test database; something you would have to design around at scale.
 *
 * We delete from `candidates` only - the resume rows follow via ON DELETE
 * CASCADE, which is itself worth verifying, and we do check that below.
 */
async function cleanup() {
  const [all] = await db.query('SELECT id, email_ct, email_iv FROM candidates');

  const ourIds = all
    .filter((row) => {
      try {
        return emailOf(row).startsWith(`${TEST_PREFIX}.`);
      } catch {
        // A row we cannot decrypt is not ours to delete. Leave it alone.
        return false;
      }
    })
    .map((row) => row.id);

  if (ourIds.length === 0) return 0;

  const [files] = await db.query(
    'SELECT stored_filename FROM resumes WHERE candidate_id IN (?)',
    [ourIds]
  );

  await db.query('DELETE FROM candidates WHERE id IN (?)', [ourIds]);

  // Delete the files those rows referenced, so repeated runs do not leave junk.
  for (const row of files) {
    try {
      await fsp.unlink(path.join(config.upload.dir, row.stored_filename));
    } catch {
      /* already gone - fine */
    }
  }
  return files.length;
}

/* ===========================================================================
 * The tests
 * ======================================================================== */

async function run() {
  console.log(`${BOLD}CV Collector - end-to-end tests${RESET}`);
  console.log(`${DIM}Target: ${BASE_URL}${RESET}`);

  /* --- prerequisites -------------------------------------------------- */
  if (!fs.existsSync(FIXTURES)) {
    console.error(`\nFixtures missing. Run first:  node scripts/make-fixtures.js\n`);
    process.exit(1);
  }

  try {
    const health = await fetch(`${BASE_URL}/api/health`);
    const healthBody = await health.json();
    if (!health.ok || healthBody.database !== 'connected') {
      console.error(`\nServer is up but unhealthy: ${JSON.stringify(healthBody)}\n`);
      process.exit(1);
    }
  } catch {
    console.error(`\nCannot reach ${BASE_URL}. Start the server first:  npm start\n`);
    process.exit(1);
  }

  await connectDb();
  const cleanedFiles = await cleanup();
  console.log(`${DIM}Cleaned ${cleanedFiles} leftover file(s) from previous runs.${RESET}`);

  /* =====================================================================
   * 1. HAPPY PATH
   * ================================================================== */
  section('1. Valid submissions');

  let hamzaCandidateId = null;
  let hamzaResumeId = null;

  await test('A valid PDF submission is accepted (201) and creates a new candidate', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('hamza'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 201, 'HTTP status');
    assertEqual(res.body.ok, true, 'body.ok');
    assertEqual(res.body.duplicate, false, 'body.duplicate');
    assertTrue(res.body.candidateId > 0, 'a candidateId was returned');
    assertTrue(res.body.resumeId > 0, 'a resumeId was returned');
    assertContains(res.body.message, 'Hamza', 'message greets the candidate');

    hamzaCandidateId = res.body.candidateId;
    hamzaResumeId = res.body.resumeId;
  });

  await test('The candidate row is really in MySQL, with the email lower-cased', async () => {
    const person = await fetchCandidate(hamzaCandidateId);
    assertTrue(Boolean(person), 'one candidate row');
    assertEqual(person.firstName, 'Hamza', 'first_name decrypts correctly');
    assertEqual(person.lastName, 'Tahir', 'last_name decrypts correctly');
    assertEqual(person.email, email('hamza'), 'email stored lower-case');
    assertTrue(person.createdAt instanceof Date, 'created_at was auto-stamped');
  });

  await test('The resume row stores our verified MIME type, not the browser claim', async () => {
    const [rows] = await db.execute('SELECT * FROM resumes WHERE id = ?', [hamzaResumeId]);
    assertEqual(rows.length, 1, 'one resume row');
    assertEqual(rows[0].candidate_id, hamzaCandidateId, 'foreign key points at the candidate');

    const filename = cryptoModule.decryptField(
      keys, rows[0].original_filename_ct, rows[0].original_filename_iv
    );
    assertEqual(filename, 'sample-cv.pdf', 'original_filename decrypts correctly');

    // We uploaded the Blob with NO content type. The stored value proves the
    // server derived it from the file's bytes.
    assertEqual(rows[0].mime_type, 'application/pdf', 'mime_type was detected, not trusted');
    assertEqual(rows[0].file_extension, '.pdf', 'file_extension');
    assertEqual(rows[0].content_fingerprint.length, 64, 'fingerprint is 64 hex chars');
    assertEqual(rows[0].file_mac.length, 64, 'file_mac is 64 hex chars');
    assertEqual(rows[0].row_mac.length, 64, 'row_mac is 64 hex chars');
  });

  await test('The file on disk DECRYPTS to exactly what we uploaded', async () => {
    const [rows] = await db.execute(
      'SELECT stored_filename, file_size_bytes, encrypted_size_bytes FROM resumes WHERE id = ?',
      [hamzaResumeId]
    );
    const diskPath = path.join(config.upload.dir, rows[0].stored_filename);
    const onDisk = await fsp.readFile(diskPath);
    const original = await fsp.readFile(path.join(FIXTURES, 'sample-cv.pdf'));

    // The bytes on disk must NOT match - they are encrypted.
    assertTrue(!onDisk.equals(original), 'the file on disk is not the plaintext');

    // But decrypting must give back exactly the original.
    const decrypted = cryptoModule.decryptFile(keys, onDisk);
    const hashOf = (b) => crypto.createHash('sha256').update(b).digest('hex');
    assertEqual(hashOf(decrypted), hashOf(original), 'decrypted contents match the upload');

    // And the recorded sizes must describe reality.
    assertEqual(rows[0].file_size_bytes, original.length, 'file_size_bytes is the plaintext size');
    assertEqual(
      rows[0].encrypted_size_bytes,
      onDisk.length,
      'encrypted_size_bytes matches the file on disk'
    );
  });

  await test('The stored filename is generated, not the user-supplied one', async () => {
    const [rows] = await db.execute('SELECT stored_filename FROM resumes WHERE id = ?', [
      hamzaResumeId,
    ]);
    const stored = rows[0].stored_filename;
    assertTrue(
      !stored.includes('sample-cv'),
      `stored_filename should not contain the original name, got "${stored}"`
    );
    // Expected shape: 2026-07-26_<32 hex chars>.pdf
    assertTrue(
      /^\d{4}-\d{2}-\d{2}_[0-9a-f]{32}\.pdf$/.test(stored),
      `unexpected stored filename format: "${stored}"`
    );
  });

  await test('A valid DOCX from a different email is accepted', async () => {
    const res = await submit({
      firstName: 'Ayesha',
      lastName: 'Khan',
      email: email('ayesha'),
      fixture: 'sample-cv.docx',
    });
    assertEqual(res.status, 201, 'HTTP status');
    assertEqual(res.body.fileType, 'Word document', 'detected file type');
  });

  await test('A Unicode name survives the round trip (proves utf8mb4 works)', async () => {
    // If the database or the connection were using latin1 or the old broken
    // "utf8", these characters would come back as ???? or mojibake.
    const res = await submit({
      firstName: 'محمد',
      lastName: 'طاہر',
      email: email('urdu'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 201, 'HTTP status');

    /* This test earns its place twice over now. The plaintext is UTF-8 encoded
     * BEFORE being encrypted and decoded back AFTER decryption, so it exercises
     * the whole chain: utf8mb4 in the database, the VARBINARY column not mangling
     * bytes, and the encode/decode round trip in crypto.js. Get any one of those
     * wrong and this returns mojibake. */
    const person = await fetchCandidate(res.body.candidateId);
    assertEqual(person.firstName, 'محمد', 'Urdu first name round-tripped intact');
    assertEqual(person.lastName, 'طاہر', 'Urdu last name round-tripped intact');
  });

  /* =====================================================================
   * 2. RETURNING CANDIDATES AND DUPLICATES
   * ================================================================== */
  section('2. Returning candidates and duplicate files');

  await test('A DIFFERENT CV for the same email adds a version, not a new candidate', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('hamza'),
      fixture: 'updated-cv.pdf',
    });
    assertEqual(res.status, 201, 'HTTP status');
    assertEqual(res.body.duplicate, false, 'not flagged as duplicate');
    assertEqual(res.body.candidateId, hamzaCandidateId, 'reused the SAME candidate id');
    assertContains(res.body.message, 'existing record', 'message says it was added to the record');

    // The one-to-many relationship in action: one candidate, two resumes.
    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM resumes WHERE candidate_id = ?',
      [hamzaCandidateId]
    );
    assertEqual(rows[0].n, 2, 'candidate now has two resumes');
  });

  await test('Only ONE candidate row exists for that email (the blind index held)', async () => {
    /* The lookup goes through the BLIND INDEX, not the email column - which no
     * longer exists in a queryable form. Compute the same HMAC the row was stored
     * with and search the unique index on it.
     *
     * This is the single most important encryption test in the suite: it proves
     * that encrypting the email did NOT cost us the uniqueness guarantee. */
    const blindIdx = cryptoModule.blindIndex(keys, email('hamza'));
    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM candidates WHERE email_blind_index = ?',
      [blindIdx]
    );
    assertEqual(rows[0].n, 1, 'exactly one candidate for the email');
  });

  await test('Re-uploading the EXACT same file is detected as a duplicate (200)', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('hamza'),
      fixture: 'updated-cv.pdf',
    });
    // 200 not 201: nothing new was created. The status code tells the truth.
    assertEqual(res.status, 200, 'HTTP status');
    assertEqual(res.body.duplicate, true, 'flagged as duplicate');

    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM resumes WHERE candidate_id = ?',
      [hamzaCandidateId]
    );
    assertEqual(rows[0].n, 2, 'still two resumes - no third copy stored');
  });

  await test('Duplicate detection is by content, so a RENAMED identical file is caught', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('hamza'),
      fixture: 'updated-cv.pdf',
      filename: 'completely-different-name.pdf',
    });
    assertEqual(res.status, 200, 'HTTP status');
    assertEqual(res.body.duplicate, true, 'same bytes recognised despite the new name');
  });

  await test('Email matching is case-insensitive (HAMZA@... is the same person)', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('hamza').toUpperCase(),
      fixture: 'sample-cv.docx',
    });
    assertEqual(res.status, 201, 'HTTP status');
    assertEqual(res.body.candidateId, hamzaCandidateId, 'matched the existing lower-case record');
  });

  await test('A corrected name overwrites the old one on a later submission', async () => {
    const res = await submit({
      firstName: 'Hamzah',
      lastName: 'Tahir',
      email: email('hamza'),
      fixture: 'sample-cv.pdf',
    });
    assertTrue(res.status === 200 || res.status === 201, `expected 200/201, got ${res.status}`);

    const person = await fetchCandidate(hamzaCandidateId);
    assertEqual(person.firstName, 'Hamzah', 'first_name was refreshed');
    assertTrue(
      person.updatedAt >= person.createdAt,
      'updated_at was re-stamped by the ON UPDATE clause'
    );
    // The MAC must have been recomputed on the update path too - the ciphertext
    // it covers changed, so a stale MAC would now fail verification.
    assertTrue(
      cryptoModule.macMatches(person.rowMac, candidateRowMac(person.raw)),
      'row_mac was recomputed when the row was updated'
    );
  });

  /* =====================================================================
   * 3. TEXT FIELD VALIDATION
   * ================================================================== */
  section('3. Text field validation');

  await test('A missing first name is rejected (422) with a field-specific error', async () => {
    const res = await submit({
      lastName: 'Tahir',
      email: email('nofirst'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertTrue(Boolean(res.body.errors.firstName), 'errors.firstName is present');
  });

  await test('A blank/whitespace-only name is rejected, not silently stored', async () => {
    const res = await submit({
      firstName: '   ',
      lastName: 'Tahir',
      email: email('blank'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertTrue(Boolean(res.body.errors.firstName), 'errors.firstName is present');
  });

  await test('A malformed email is rejected', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: 'not-an-email',
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertTrue(Boolean(res.body.errors.email), 'errors.email is present');
  });

  await test('ALL invalid fields are reported at once, not one at a time', async () => {
    const res = await submit({
      firstName: '',
      lastName: '',
      email: 'bad',
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertEqual(Object.keys(res.body.errors).length, 3, 'three errors returned together');
  });

  await test('A name over 80 characters is rejected (matches VARCHAR(80))', async () => {
    const res = await submit({
      firstName: 'A'.repeat(81),
      lastName: 'Tahir',
      email: email('toolong'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertContains(res.body.errors.firstName, '80', 'error mentions the limit');
  });

  await test('An HTML/script payload in a name is rejected (XSS attempt)', async () => {
    const res = await submit({
      firstName: '<script>alert(1)</script>',
      lastName: 'Tahir',
      email: email('xss'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertTrue(Boolean(res.body.errors.firstName), 'the angle brackets were refused');
  });

  await test('A SQL injection payload is treated as ordinary text, not SQL', async () => {
    // The point is not just that it is rejected - it is that the server survives.
    // If prepared statements were not being used, this string could drop a table.
    const res = await submit({
      firstName: "Robert'); DROP TABLE candidates;--",
      lastName: 'Tahir',
      email: email('sqli'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'rejected by name validation');

    // Prove the table is still there and still has our rows.
    const [rows] = await db.execute('SELECT COUNT(*) AS n FROM candidates');
    assertTrue(rows[0].n > 0, 'candidates table still exists and has rows');
  });

  await test('A SQL injection payload in the EMAIL field also cannot execute', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: "x'; DROP TABLE resumes; --@example.com",
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 422, 'rejected by email validation');

    const [rows] = await db.execute(
      `SELECT COUNT(*) AS n FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'resumes'`,
      [config.db.database]
    );
    assertEqual(rows[0].n, 1, 'resumes table still exists');
  });

  await test('A zero-width character cannot be used to fake a distinct email', async () => {
    // "hamza" with a zero-width space inside would look identical but be a
    // different string - and would slip past the UNIQUE index if not stripped.
    const sneaky = `${TEST_PREFIX}.ham​za@example.com`;
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: sneaky,
      fixture: 'sample-cv.docx',
    });
    // 201 or 200 are both fine here: 200 just means this DOCX was already on
    // file from an earlier test in this suite. The assertion that matters is the
    // next one - that the invisible character did NOT create a second person.
    assertTrue([200, 201].includes(res.status), `expected 200 or 201, got ${res.status}`);
    assertEqual(res.body.candidateId, hamzaCandidateId, 'collapsed onto the existing candidate');

    /* Prove it directly. A LIKE pattern is no longer possible against the
     * encrypted email, so instead: both the clean and the sneaky address must
     * produce the SAME blind index. If the zero-width character survived
     * normalisation they would differ, and the UNIQUE index would have allowed a
     * second row. */
    const cleanIdx = cryptoModule.blindIndex(keys, email('hamza'));
    const sneakyIdx = cryptoModule.blindIndex(keys, sneaky);
    assertEqual(sneakyIdx, cleanIdx, 'the invisible character produced the same blind index');

    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM candidates WHERE email_blind_index = ?',
      [cleanIdx]
    );
    assertEqual(rows[0].n, 1, 'no lookalike duplicate candidate was created');
  });

  /* =====================================================================
   * 4. FILE VALIDATION  - the security-critical section
   * ================================================================== */
  section('4. File validation (magic bytes)');

  await test('No file attached is rejected (422)', async () => {
    const res = await submit({
      firstName: 'Hamza',
      lastName: 'Tahir',
      email: email('nofile'),
    });
    assertEqual(res.status, 422, 'HTTP status');
    assertTrue(Boolean(res.body.errors.resume), 'errors.resume is present');
  });

  await test('An .exe renamed to .pdf is rejected (415) - THE key security test', async () => {
    const res = await submit({
      firstName: 'Attacker',
      lastName: 'Person',
      email: email('exe'),
      fixture: 'fake-cv.pdf',
    });
    assertEqual(res.status, 415, 'HTTP status');
    assertContains(res.body.errors.resume, 'Windows program', 'error identifies the real type');
  });

  await test('A PNG renamed to .pdf is rejected', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('png'),
      fixture: 'image-as-cv.pdf',
    });
    assertEqual(res.status, 415, 'HTTP status');
    assertContains(res.body.errors.resume, 'PNG', 'error identifies it as a PNG');
  });

  await test('A plain ZIP renamed to .docx is rejected (signature alone is not enough)', async () => {
    // This is the case that defeats code checking only the "PK" magic number.
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('zip'),
      fixture: 'not-really.docx',
    });
    assertEqual(res.status, 415, 'HTTP status');
    assertContains(res.body.errors.resume, 'ZIP archive', 'error explains it is just a zip');
  });

  await test('A real DOCX labelled .doc is rejected (extension/content mismatch)', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('mislabel'),
      fixture: 'mislabelled.doc',
    });
    assertEqual(res.status, 415, 'HTTP status');
    assertContains(res.body.errors.resume, '.docx', 'error suggests the correct extension');
  });

  await test('A .txt file is rejected on extension', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('txt'),
      fixture: 'notes.txt',
    });
    assertEqual(res.status, 415, 'HTTP status');
  });

  await test('A file over 5 MB is rejected (413) even though it is a valid PDF', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('big'),
      fixture: 'oversized.pdf',
    });
    assertEqual(res.status, 413, 'HTTP status');
    assertContains(res.body.errors.resume, 'MB', 'error mentions the size limit');
  });

  await test('A suspiciously tiny file is rejected', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('tiny'),
      fixture: 'tiny.pdf',
    });
    assertEqual(res.status, 415, 'HTTP status');
    assertContains(res.body.errors.resume, 'too small', 'error explains why');
  });

  await test('A 0-byte file is rejected', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('empty'),
      fixture: 'empty.pdf',
    });
    assertEqual(res.status, 415, 'HTTP status');
  });

  await test('A double extension (.pdf.exe) is rejected', async () => {
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('double'),
      fixture: 'sample-cv.pdf',
      filename: 'resume.pdf.exe',
    });
    assertEqual(res.status, 415, 'HTTP status');
  });

  await test('A path traversal filename cannot escape the uploads folder', async () => {
    // Even if this were accepted, storage.js generates its own name - so the
    // traversal string never reaches a filesystem path. Confirm nothing landed
    // outside uploads/.
    const res = await submit({
      firstName: 'Test',
      lastName: 'User',
      email: email('traversal'),
      fixture: 'sample-cv.pdf',
      filename: '../../../src/server.js.pdf',
    });
    assertTrue([201, 415].includes(res.status), `expected 201 or 415, got ${res.status}`);

    // The real assertion: our source file is untouched.
    const serverJs = await fsp.readFile(path.join(config.projectRoot, 'src', 'server.js'), 'utf8');
    assertContains(serverJs, 'CV Collector starting', 'src/server.js was not overwritten');

    if (res.status === 201) {
      const [rows] = await db.execute('SELECT stored_filename FROM resumes WHERE id = ?', [
        res.body.resumeId,
      ]);
      assertTrue(
        !rows[0].stored_filename.includes('..'),
        `stored_filename contains traversal: ${rows[0].stored_filename}`
      );
    }
  });

  await test('No rejected upload left a file behind in uploads/', async () => {
    /* Because we use memoryStorage, nothing is written until every check passes.
     * That matters more with encryption on: diskStorage would have written the
     * rejected file in PLAINTEXT before our code ever saw it. */
    const ourIds = await testCandidateIds();
    if (ourIds.length === 0) {
      throw new Error('expected at least one test candidate to exist');
    }
    const [rows] = await db.query(
      'SELECT stored_filename FROM resumes WHERE candidate_id IN (?)',
      [ourIds]
    );

    // Every row must reference a file that is really on disk, and every one of
    // those files must be in our encrypted format.
    for (const row of rows) {
      const filePath = path.join(config.upload.dir, row.stored_filename);
      assertTrue(fs.existsSync(filePath), `row references a missing file: ${row.stored_filename}`);
      const blob = await fsp.readFile(filePath);
      assertTrue(
        cryptoModule.looksEncrypted(blob),
        `${row.stored_filename} is not in the encrypted format - plaintext leaked to disk`
      );
    }
  });

  /* =====================================================================
   * 5. THE LOGIN GATE
   *
   * The whole application sits behind the email-code login - the CV form included.
   * These tests exercise the session layer over real HTTP; scripts/auth-test.js
   * covers code generation, hashing and the allowlist in isolation.
   * ================================================================== */
  section('5. The login gate');

  /* --------------------------------------------------------------------
   * 5a. THE REAL LOGIN FLOW, over HTTP, the way a browser does it.
   *
   * The tests further down mint a session cookie directly, which is the right
   * way to test the twenty routes that merely need to be behind a login. These
   * few walk the actual flow, because a gate you can only open by forging the
   * key is not a gate anyone has proved works.
   *
   * NOTE: this section needs the request limits relaxed, since it asks for
   * several codes in a few seconds. Start the server with:
   *
   *   $env:OTP_MAX_REQUESTS_PER_WINDOW=500
   *   $env:OTP_RESEND_COOLDOWN_SECONDS=1
   *   $env:RATE_LIMIT_MAX=500
   *   npm start
   * ------------------------------------------------------------------ */

  /** A cookie jar, because the challenge and the session both ride in cookies. */
  const browser = { jar: {} };

  function browserCookieHeader() {
    return Object.entries(browser.jar)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  function absorbCookies(response) {
    const lines = response.headers.getSetCookie ? response.headers.getSetCookie() : [];
    for (const line of lines) {
      const [pair] = line.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      // An empty value with Max-Age=0 is a deletion.
      if (value === '') delete browser.jar[name];
      else browser.jar[name] = value;
    }
  }

  async function browserPost(pathname, body) {
    const response = await fetch(`${BASE_URL}${pathname}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: browserCookieHeader() },
      body: JSON.stringify(body || {}),
    });
    absorbCookies(response);
    const text = await response.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: response.status, body: json };
  }

  async function codeFromLog(to) {
    const records = await mailer.readDevelopmentCodes({ limit: 200 });
    for (let i = records.length - 1; i >= 0; i -= 1) {
      if (records[i].to === to) return records[i].code;
    }
    return null;
  }

  /**
   * Wait for a code to appear.
   *
   * The server deliberately does NOT await the send before responding - awaiting
   * would make an authorised address measurably slower than an unauthorised one,
   * which is the timing leak the design exists to avoid. So the response can
   * arrive before the code is written, and the test must poll rather than assume.
   */
  async function waitForLoginCode(to, timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const code = await codeFromLog(to);
      if (code) return code;
      await new Promise((r) => setTimeout(r, 50));
    }
    return null;
  }

  await test('LOGIN FLOW: an unauthorised address gets an identical response', async () => {
    /* THE anti-enumeration test. If the reply differed, the login form would be an
     * oracle for the allowlist - type addresses until one is accepted - and the
     * point of storing only an HMAC of the address would be lost. */
    if (fs.existsSync(mailer.LOG_FILE)) await fsp.unlink(mailer.LOG_FILE);

    browser.jar = {};
    const stranger = await browserPost('/auth/request-code', { email: email('stranger') });
    assertEqual(stranger.status, 200, 'HTTP status');
    // Lower-cased before matching - assertContains is case-sensitive, and the
    // message begins the sentence with a capital.
    assertContains(
      stranger.body.message.toLowerCase(),
      'if that address is authorised',
      'the wording does not claim an email was sent'
    );
    assertTrue(Boolean(browser.jar.cvc_challenge), 'a challenge cookie is set even so');

    // And crucially: nothing was actually emailed.
    await new Promise((r) => setTimeout(r, 700));
    assertEqual(await codeFromLog(email('stranger')), null, 'no code was generated for it');

    browser.jar = {};
    const real = await browserPost('/auth/request-code', { email: ALLOWED_EMAIL });
    assertEqual(real.status, 200, 'HTTP status for the authorised address');
    assertEqual(
      real.body.message,
      stranger.body.message,
      'the message is byte-identical for both'
    );
  });

  await test('LOGIN FLOW: a code arrives, and the wrong one is refused', async () => {
    const code = await waitForLoginCode(ALLOWED_EMAIL);
    assertTrue(/^\d{6}$/.test(code || ''), `a six-digit code was issued, got ${code}`);

    const wrong = String((Number(code) + 1) % 1000000).padStart(6, '0');
    const bad = await browserPost('/auth/verify-code', { code: wrong });
    assertEqual(bad.status, 401, 'HTTP status');
    assertEqual(
      bad.body.attemptsLeft,
      config.otp.maxAttempts - 1,
      'the remaining attempts are reported'
    );
  });

  await test('LOGIN FLOW: the correct code signs you in', async () => {
    const code = await waitForLoginCode(ALLOWED_EMAIL);
    const ok = await browserPost('/auth/verify-code', { code });
    assertEqual(ok.status, 200, 'HTTP status');
    assertTrue(Boolean(browser.jar.cvc_session), 'a session cookie is issued');
    assertTrue(!browser.jar.cvc_challenge, 'the challenge cookie is cleared');

    // And the app is now reachable with that cookie - no forging involved.
    const home = await fetch(`${BASE_URL}/`, {
      headers: { Accept: 'text/html', Cookie: browserCookieHeader() },
    });
    assertEqual(home.status, 200, 'the CV form is served');
    assertContains(await home.text(), 'Submit a CV', 'it really is the form');
  });

  await test('LOGIN FLOW: the code is single-use', async () => {
    const code = await waitForLoginCode(ALLOWED_EMAIL);
    const replay = await browserPost('/auth/verify-code', { code });
    assertEqual(replay.status, 401, 'replaying the code fails');
  });

  await test('LOGIN FLOW: too many wrong attempts destroys the code', async () => {
    /* The limit the whole security argument rests on. Five attempts against a
     * million possibilities, and on the fifth failure the code is destroyed rather
     * than merely rejected - so an attacker cannot keep guessing. */
    browser.jar = {};
    await browserPost('/auth/request-code', { email: ALLOWED_EMAIL });
    const code = await waitForLoginCode(ALLOWED_EMAIL);

    let last = null;
    for (let i = 1; i <= config.otp.maxAttempts + 1; i += 1) {
      const wrong = String((Number(code) + i) % 1000000).padStart(6, '0');
      last = await browserPost('/auth/verify-code', { code: wrong });
    }
    assertEqual(last.status, 429, 'locked out');
    assertEqual(last.body.restart, true, 'the UI is told to start over');

    // Even the CORRECT code no longer works.
    const afterLock = await browserPost('/auth/verify-code', { code });
    assertEqual(afterLock.status, 401, 'the correct code is dead too');
  });

  await test('LOGIN FLOW: a malformed address is refused', async () => {
    browser.jar = {};
    for (const bad of ['not-an-email', '', 'a@b', '@example.com']) {
      const res = await browserPost('/auth/request-code', { email: bad });
      assertEqual(res.status, 422, `"${bad}" should be 422, got ${res.status}`);
    }
  });

  await test('LOGIN FLOW: verifying with no challenge cookie fails', async () => {
    const response = await fetch(`${BASE_URL}/auth/verify-code`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: '123456' }),
    });
    assertEqual(response.status, 401, 'HTTP status');
    const body = await response.json();
    assertEqual(body.restart, true, 'the UI is told to start over');
  });

  await test('LOGIN FLOW: /auth/status describes the method without leaking', async () => {
    const response = await fetch(`${BASE_URL}/auth/status`);
    const body = await response.json();
    assertEqual(body.loginMethod, 'email-code', 'login method');
    assertEqual(body.codeLength, 6, 'code length');
    assertEqual(body.maxAttempts, config.otp.maxAttempts, 'attempt cap is published');
    const asText = JSON.stringify(body);
    assertTrue(!asText.includes('@'), 'no address anywhere in the response');
    assertTrue(!asText.includes(ALLOWED_EMAIL.split('@')[1]), 'not even the domain');
  });

  /* --------------------------------------------------------------------
   * 5b. The gate itself, using minted session cookies.
   * ------------------------------------------------------------------ */

  await test('The CV form page requires a session (redirects to /login)', async () => {
    const response = await fetch(`${BASE_URL}/`, {
      headers: { Accept: 'text/html' },
      redirect: 'manual',
    });
    assertEqual(response.status, 302, 'HTTP status');
    assertEqual(response.headers.get('location'), '/login', 'redirected to the login page');
  });

  await test('The CV form page IS served with a valid session', async () => {
    const response = await fetch(`${BASE_URL}/`, {
      headers: { Accept: 'text/html', Cookie: sessionCookie() },
    });
    assertEqual(response.status, 200, 'HTTP status');
    const html = await response.text();
    assertContains(html, 'Submit a CV', 'the form is present');
    assertContains(html, 'Sign out', 'the session bar is present');
  });

  await test('index.html cannot be fetched directly to bypass the gate', async () => {
    /* THE test that proves the gate is real. The form lives in private/, which
     * express.static never sees, and static serving has index:false. If either
     * changed, one of these URLs would return the form to an anonymous caller and
     * the login would be decoration. */
    for (const guess of ['/index.html', '/public/index.html', '/private/index.html']) {
      const response = await fetch(`${BASE_URL}${guess}`, { redirect: 'manual' });
      assertTrue(
        response.status === 404 || response.status === 302,
        `${guess} must not serve the form anonymously (got ${response.status})`
      );
      if (response.status === 200) {
        const body = await response.text();
        assertTrue(!body.includes('Submit a CV'), `${guess} leaked the form`);
      }
    }
  });

  await test('Submitting a CV requires a session (401 JSON)', async () => {
    /* Gating the PAGE alone would achieve nothing - the endpoint is what writes to
     * the database, and curl does not care about pages. */
    const res = await submit({
      firstName: 'Nobody',
      lastName: 'Anonymous',
      email: email('nosession'),
      fixture: 'sample-cv.pdf',
      cookie: null,
    });
    assertEqual(res.status, 401, 'HTTP status');
    assertEqual(res.body.ok, false, 'body.ok');
    assertEqual(res.body.loginUrl, '/login', 'it points the caller at the login page');
  });

  await test('No row was created by the unauthenticated attempt', async () => {
    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM candidates WHERE email_blind_index = ?',
      [cryptoModule.blindIndex(keys, email('nosession'))]
    );
    assertEqual(rows[0].n, 0, 'nothing was written');
  });

  await test('A TAMPERED session cookie is rejected', async () => {
    const good = sessionCookie();
    const broken = good.slice(0, -1) + (good.at(-1) === 'A' ? 'B' : 'A');
    const res = await submit({
      firstName: 'Tamper',
      lastName: 'Session',
      email: email('tampersess'),
      fixture: 'sample-cv.pdf',
      cookie: broken,
    });
    assertEqual(res.status, 401, 'HTTP status');
  });

  await test('An EXPIRED session is rejected', async () => {
    const res = await submit({
      firstName: 'Expired',
      lastName: 'Session',
      email: email('expired'),
      fixture: 'sample-cv.pdf',
      cookie: sessionCookie(ALLOWED_EMAIL, { ttlSeconds: -60 }),
    });
    assertEqual(res.status, 401, 'HTTP status');
  });

  await test('A session from a DIFFERENT epoch is rejected', async () => {
    /* Bumping SESSION_EPOCH in the app-vault payload is the mass-revocation switch: every existing
     * session dies at once, with no session store to clear. */
    const res = await submit({
      firstName: 'Old',
      lastName: 'Epoch',
      email: email('epoch'),
      fixture: 'sample-cv.pdf',
      cookie: sessionCookie(ALLOWED_EMAIL, { epoch: config.session.epoch + 1 }),
    });
    assertEqual(res.status, 401, 'HTTP status');
  });

  await test('A validly signed session for an UNAUTHORISED email is still rejected', async () => {
    /* THE most important auth test here. The token is genuinely signed with the
     * server's own key - cryptographically perfect. It is refused purely because
     * the email is not on the allowlist, and that is re-checked on EVERY request
     * rather than only at login.
     *
     * That is what makes removing someone from AUTHORIZED_USERS take effect
     * immediately instead of leaving their session alive for hours. */
    const res = await submit({
      firstName: 'Not',
      lastName: 'Allowed',
      email: email('unauth'),
      fixture: 'sample-cv.pdf',
      cookie: sessionCookie('attacker@evil.com'),
    });
    assertEqual(res.status, 401, 'HTTP status');
  });

  await test('The short-lived login-challenge cookie cannot be used as a session', async () => {
    // Same signing key, different `purpose`. Without the purpose check, the
    // ten-minute login-challenge token would work as an eight-hour session.
    const res = await submit({
      firstName: 'Wrong',
      lastName: 'Purpose',
      email: email('purpose'),
      fixture: 'sample-cv.pdf',
      cookie: sessionCookie(ALLOWED_EMAIL, { claims: { purpose: 'login-challenge' } }),
    });
    assertEqual(res.status, 401, 'HTTP status');
  });

  await test('A cross-site submission is refused (CSRF protection)', async () => {
    /* SameSite=Lax already stops the browser attaching the cookie to a cross-site
     * request. requireSameOrigin is the second, independent layer - it checks
     * Sec-Fetch-Site, which page JavaScript cannot forge. */
    const form = new FormData();
    form.append('firstName', 'Cross');
    form.append('lastName', 'Site');
    form.append('email', email('csrf'));
    const bytes = await fsp.readFile(path.join(FIXTURES, 'sample-cv.pdf'));
    form.append('resume', new Blob([bytes]), 'sample-cv.pdf');

    const response = await fetch(`${BASE_URL}/api/submissions`, {
      method: 'POST',
      headers: {
        Cookie: sessionCookie(),
        'Sec-Fetch-Site': 'cross-site',
        Origin: 'https://evil.example.com',
      },
      body: form,
    });
    assertEqual(response.status, 403, 'HTTP status');

    const [rows] = await db.execute(
      'SELECT COUNT(*) AS n FROM candidates WHERE email_blind_index = ?',
      [cryptoModule.blindIndex(keys, email('csrf'))]
    );
    assertEqual(rows[0].n, 0, 'nothing was written');
  });

  await test('The login page itself is reachable without a session', async () => {
    // A login page that required a login would be an infinite redirect.
    const response = await fetch(`${BASE_URL}/login`);
    assertEqual(response.status, 200, 'HTTP status');
    const html = await response.text();
    assertContains(html, 'Send me a code', 'the sign-in button is present');
    assertTrue(!html.includes('type="password"'), 'there is no password field - by design');
  });

  await test('The health check stays open (monitoring needs it, it exposes nobody)', async () => {
    const response = await fetch(`${BASE_URL}/api/health`);
    assertEqual(response.status, 200, 'HTTP status');
    const body = await response.json();
    assertEqual(body.database, 'connected', 'database status');
    assertTrue(!JSON.stringify(body).includes('@'), 'no personal data in the response');
  });

  await test('/auth/status reveals the setup state but NOT any email', async () => {
    const response = await fetch(`${BASE_URL}/auth/status`);
    assertEqual(response.status, 200, 'HTTP status');
    const body = await response.json();
    assertTrue(typeof body.authorizedAccountCount === 'number', 'it reports a count');
    const asText = JSON.stringify(body);
    assertTrue(!asText.includes('@'), 'no email address appears anywhere in the response');
    assertTrue(
      !asText.includes(ALLOWED_EMAIL.split('@')[1]),
      'not even the domain'
    );
  });

  await test('A signed-in user sees their identity at /auth/me, and nothing more', async () => {
    const response = await fetch(`${BASE_URL}/auth/me`, {
      headers: { Cookie: sessionCookie() },
    });
    assertEqual(response.status, 200, 'HTTP status');
    const body = await response.json();
    assertEqual(body.email, ALLOWED_EMAIL, 'email');
    assertEqual(body.signedIn, true, 'signedIn');

    const cookieValue = sessionCookie().split('=')[1];
    const asText = JSON.stringify(body);
    assertTrue(!('jti' in body), 'the internal session id is not exposed');
    assertTrue(!asText.includes(cookieValue), 'the session token itself is not echoed back');
    assertTrue(!asText.includes('purpose'), 'internal session claims are not exposed');
  });

  await test('Sign-out clears the session cookie', async () => {
    const response = await fetch(`${BASE_URL}/auth/logout`, {
      method: 'POST',
      headers: { Cookie: sessionCookie() },
    });
    assertEqual(response.status, 200, 'HTTP status');
    assertContains(
      response.headers.get('set-cookie') || '',
      'Max-Age=0',
      'the cookie is expired immediately'
    );
  });

  await test('A GET on /auth/logout does nothing (only POST signs out)', async () => {
    /* A GET logout can be fired by any <img src="/auth/logout"> anywhere on the
     * internet, or by a browser prefetching a link on hover. */
    const response = await fetch(`${BASE_URL}/auth/logout`, {
      headers: { Cookie: sessionCookie() },
    });
    assertTrue(response.status === 404 || response.status === 405, `got ${response.status}`);
  });

  await test('Uploaded CVs are NOT reachable as static files', async () => {
    // If uploads/ were served by express.static, every applicant's CV would be
    // downloadable by anyone who guessed a URL.
    const ourIds = await testCandidateIds();
    const [rows] = await db.query(
      'SELECT stored_filename FROM resumes WHERE candidate_id IN (?) LIMIT 1',
      [ourIds]
    );
    assertTrue(rows.length > 0, 'need at least one stored file for this test');

    for (const guess of [
      `/uploads/${rows[0].stored_filename}`,
      `/${rows[0].stored_filename}`,
      `/../uploads/${rows[0].stored_filename}`,
    ]) {
      const response = await fetch(`${BASE_URL}${guess}`, {
        headers: { Cookie: sessionCookie() },
        redirect: 'manual',
      });
      assertTrue(
        response.status >= 400 || response.status === 302,
        `${guess} should not be downloadable (got ${response.status})`
      );
    }
  });

  await test('The .env file is not reachable over HTTP', async () => {
    for (const guess of ['/.env', '/../.env', '/%2e%2e/.env']) {
      const response = await fetch(`${BASE_URL}${guess}`, { redirect: 'manual' });
      assertTrue(
        response.status >= 400 || response.status === 302,
        `${guess} returned ${response.status}`
      );
    }
  });

  /* =====================================================================
   * 6. THE ADMIN SURFACE IS GONE
   *
   * The dashboard that listed candidates, decrypted their details, served CV
   * downloads and exported a CSV has been DELETED - routes, HTML, CSS and JS.
   *
   * These tests exist because "removed" is a claim that decays. A future refactor
   * could re-add a router; a copied line could re-mount it. Asserting 404 on every
   * shape of admin URL turns the removal into something the suite enforces rather
   * than something a comment asserts.
   * ================================================================== */
  section('6. The admin surface is gone');

  await test('Every admin URL returns 404, even WITH a valid session', async () => {
    /* Note the valid session. The point is not that these are protected - it is
     * that they do not exist. An authorised user cannot reach them either, which
     * is the requirement: nobody opens the admin panel, by any means. */
    const paths = [
      '/admin',
      '/admin/',
      '/api/admin',
      '/api/admin/',
      '/api/admin/submissions',
      '/api/admin/stats',
      '/api/admin/export.csv',
      '/api/admin/candidates/1/resumes',
      '/api/admin/resumes/1/download',
      '/admin/index.html',
      '/api/admin/anything/at/all',
    ];
    for (const p of paths) {
      const response = await fetch(`${BASE_URL}${p}`, {
        headers: { Cookie: sessionCookie(), Accept: 'text/html' },
        redirect: 'manual',
      });
      assertEqual(response.status, 404, `${p} must be 404`);
    }
  });

  await test('No admin URL leaks decrypted data in its body', async () => {
    const person = await fetchCandidate(hamzaCandidateId);
    for (const p of ['/api/admin/submissions', '/api/admin/export.csv', '/admin']) {
      const response = await fetch(`${BASE_URL}${p}`, {
        headers: { Cookie: sessionCookie() },
      });
      const body = await response.text();
      assertTrue(!body.includes(person.email), `${p} must not contain a candidate email`);
      assertTrue(!body.includes(person.firstName), `${p} must not contain a candidate name`);
    }
  });

  await test('State-changing admin verbs are 404 too, and change nothing', async () => {
    const before = await db.execute('SELECT COUNT(*) AS n FROM candidates');
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const response = await fetch(`${BASE_URL}/api/admin/candidates/${hamzaCandidateId}`, {
        method,
        headers: { Cookie: sessionCookie() },
      });
      assertEqual(response.status, 404, `${method} must be 404`);
    }
    const after = await db.execute('SELECT COUNT(*) AS n FROM candidates');
    assertEqual(after[0][0].n, before[0][0].n, 'the candidate count is unchanged');
  });

  await test('The admin page files are not on disk at all', async () => {
    /* Deleted, not merely unrouted. A file that exists can be served by accident;
     * a file that does not exist cannot. */
    for (const relative of [
      'private/admin.html',
      'public/js/admin.js',
      'public/css/admin.css',
      'src/routes/admin.js',
    ]) {
      assertTrue(
        !fs.existsSync(path.join(config.projectRoot, relative)),
        `${relative} must not exist`
      );
    }
  });

  await test('No source file still mounts an admin router', async () => {
    // Catches the specific regression of someone re-adding the mount.
    for (const relative of ['src/server.js', 'src/routes/auth.js']) {
      const source = fs.readFileSync(path.join(config.projectRoot, relative), 'utf8');
      assertTrue(
        !/require\(['"]\.\/routes\/admin['"]\)|require\(['"]\.\.\/routes\/admin['"]\)/.test(source),
        `${relative} must not require an admin router`
      );
    }
  });

  /* =====================================================================
   * 7. CASCADE DELETE
   *
   * There is no delete endpoint any more - deletion happens with SQL or with
   * npm run db:reset. So this tests the DATABASE guarantee directly, which is
   * where the guarantee actually lives: ON DELETE CASCADE in the foreign key.
   * ================================================================== */
  section('7. Delete and cascade');

  await test('Deleting a candidate row cascades to their resume rows', async () => {
    // Use the Ayesha record so the Hamza data stays available above.
    // Looked up via the blind index, since there is no email column to query.
    const [before] = await db.execute(
      'SELECT id FROM candidates WHERE email_blind_index = ?',
      [cryptoModule.blindIndex(keys, email('ayesha'))]
    );
    assertEqual(before.length, 1, 'the candidate exists before deleting');
    const targetId = before[0].id;

    const [resumesBefore] = await db.execute(
      'SELECT stored_filename FROM resumes WHERE candidate_id = ?',
      [targetId]
    );
    assertTrue(resumesBefore.length > 0, 'they have at least one resume');

    // One statement, against `candidates` only.
    await db.execute('DELETE FROM candidates WHERE id = ?', [targetId]);

    const [candidatesAfter] = await db.execute('SELECT id FROM candidates WHERE id = ?', [targetId]);
    assertEqual(candidatesAfter.length, 0, 'candidate row gone');

    /* We never touched `resumes`. The foreign key did this - which is the whole
     * reason the constraint is declared with ON DELETE CASCADE rather than left to
     * application code to remember. */
    const [resumesAfter] = await db.execute(
      'SELECT id FROM resumes WHERE candidate_id = ?',
      [targetId]
    );
    assertEqual(resumesAfter.length, 0, 'resume rows cascaded away automatically');

    /* NOTE the files are still on disk. SQL knows nothing about the filesystem,
     * so deleting rows by hand leaves orphaned encrypted files - which is exactly
     * why scripts/reset-data.js handles both halves. Clean up after ourselves. */
    for (const row of resumesBefore) {
      const filePath = path.join(config.upload.dir, row.stored_filename);
      if (fs.existsSync(filePath)) await fsp.unlink(filePath);
    }
  });



  await test('No orphan resume rows exist anywhere in the database', async () => {
    const [rows] = await db.execute(
      `SELECT COUNT(*) AS n FROM resumes r
         LEFT JOIN candidates c ON c.id = r.candidate_id
        WHERE c.id IS NULL`
    );
    assertEqual(rows[0].n, 0, 'referential integrity intact');
  });

  /* =====================================================================
   * 8. MISCELLANEOUS
   * ================================================================== */
  section('8. Headers, errors and edge cases');

  await test('Security headers are present on the login page', async () => {
    /* Checked on /login rather than / because / now redirects when unauthenticated.
     * /login is the one page an anonymous visitor actually receives, so it is the
     * one whose headers matter most. */
    const response = await fetch(`${BASE_URL}/login`);
    assertEqual(response.status, 200, 'HTTP status');
    assertTrue(
      Boolean(response.headers.get('content-security-policy')),
      'Content-Security-Policy is set'
    );
    assertEqual(response.headers.get('x-content-type-options'), 'nosniff', 'nosniff');
    assertEqual(response.headers.get('x-frame-options'), 'SAMEORIGIN', 'X-Frame-Options');
    assertTrue(!response.headers.get('x-powered-by'), 'X-Powered-By is hidden');
  });

  await test('The CSP has no unsafe-inline for scripts', async () => {
    /* The reason the login page loads no third-party script at all. A hosted
     * sign-in widget would have required loosening this, and a strict script-src
     * is what makes XSS hard rather than merely inconvenient. */
    const response = await fetch(`${BASE_URL}/login`);
    const csp = response.headers.get('content-security-policy') || '';
    assertContains(csp, "script-src 'self'", "script-src is limited to 'self'");
    assertTrue(!/script-src[^;]*unsafe-inline/.test(csp), 'no unsafe-inline for scripts');
    assertTrue(!/script-src[^;]*unsafe-eval/.test(csp), 'no unsafe-eval');
    assertContains(csp, "object-src 'none'", 'object-src is none');
  });

  await test('Security headers are present on the form page too', async () => {
    const response = await fetch(`${BASE_URL}/`, {
      headers: { Accept: 'text/html', Cookie: sessionCookie() },
    });
    assertEqual(response.status, 200, 'HTTP status');
    assertTrue(
      Boolean(response.headers.get('content-security-policy')),
      'Content-Security-Policy is set'
    );
    assertEqual(response.headers.get('x-content-type-options'), 'nosniff', 'nosniff');
  });

  await test('An unknown API path returns JSON 404, not an HTML page', async () => {
    const response = await fetch(`${BASE_URL}/api/does-not-exist`);
    assertEqual(response.status, 404, 'HTTP status');
    const body = await response.json();
    assertEqual(body.ok, false, 'body.ok');
  });

  await test('A GET on the submissions endpoint is refused', async () => {
    const response = await fetch(`${BASE_URL}/api/submissions`, {
      headers: { Cookie: sessionCookie() },
    });
    assertTrue(response.status === 404 || response.status === 405, `got ${response.status}`);
  });

  await test('A JSON body (instead of multipart) is rejected cleanly, not crashed on', async () => {
    const response = await fetch(`${BASE_URL}/api/submissions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: sessionCookie() },
      body: JSON.stringify({ firstName: 'X', lastName: 'Y', email: 'x@y.com' }),
    });
    // No file present, so 422 is the correct answer. The key point is that the
    // server responds sensibly instead of throwing a 500.
    assertTrue(response.status < 500, `should not be a server error, got ${response.status}`);
  });

  await test('The health endpoint reports a healthy database', async () => {
    const response = await fetch(`${BASE_URL}/api/health`);
    assertEqual(response.status, 200, 'HTTP status');
    const body = await response.json();
    assertEqual(body.database, 'connected', 'database status');
  });

  /* =====================================================================
   * 9. ENCRYPTION
   *
   * The section that proves the encryption is real rather than decorative.
   * ================================================================== */
  section('9. Encryption at rest');

  await test('MySQL stores CIPHERTEXT - the plaintext email is nowhere in the row', async () => {
    const [rows] = await db.execute(
      'SELECT first_name_ct, last_name_ct, email_ct FROM candidates WHERE id = ?',
      [hamzaCandidateId]
    );
    const allBytes = Buffer.concat([rows[0].first_name_ct, rows[0].last_name_ct, rows[0].email_ct]);

    // The most direct test possible: search the raw stored bytes for the values.
    assertTrue(
      !allBytes.includes(Buffer.from(email('hamza'), 'utf8')),
      'the email address must not appear in the stored bytes'
    );
    assertTrue(
      !allBytes.includes(Buffer.from('Hamza', 'utf8')),
      'the name must not appear in the stored bytes'
    );
    assertTrue(
      !allBytes.includes(Buffer.from('example.com', 'utf8')),
      'not even the domain may appear'
    );
  });

  await test('Encrypting the SAME value twice gives DIFFERENT ciphertext (random IV)', async () => {
    /* If this ever fails, the IV is being reused - and an attacker reading the
     * database could tell which rows share a value without decrypting anything.
     * That is the failure mode that makes ECB mode notorious. */
    const a = cryptoModule.encryptField(keys, 'identical@example.com');
    const b = cryptoModule.encryptField(keys, 'identical@example.com');

    assertTrue(!a.ct.equals(b.ct), 'ciphertext differs between two encryptions');
    assertTrue(!a.iv.equals(b.iv), 'a fresh IV was generated each time');
    assertEqual(a.iv.length, 16, 'the IV is 16 bytes (AES block size)');

    // And both must still decrypt back to the same value.
    assertEqual(
      cryptoModule.decryptField(keys, a.ct, a.iv),
      cryptoModule.decryptField(keys, b.ct, b.iv),
      'both decrypt to the same plaintext'
    );
  });

  await test('The blind index IS deterministic (which is what makes lookup possible)', async () => {
    const one = cryptoModule.blindIndex(keys, email('hamza'));
    const two = cryptoModule.blindIndex(keys, email('hamza'));
    assertEqual(one, two, 'same input gives the same index');
    assertEqual(one.length, 64, '64 hex characters (HMAC-SHA256)');

    // Case and whitespace must normalise to the same index, or the "same person"
    // logic breaks the moment someone types their email differently.
    assertEqual(
      cryptoModule.blindIndex(keys, `  ${email('hamza').toUpperCase()}  `),
      one,
      'case and surrounding whitespace normalise away'
    );

    assertTrue(
      cryptoModule.blindIndex(keys, email('ayesha')) !== one,
      'different emails give different indexes'
    );
  });

  await test('The blind index is KEYED, not a plain hash (no rainbow table attack)', async () => {
    /* A bare SHA-256 of an email is computable by anyone - and there are few
     * enough real addresses to enumerate them all. HMAC mixes in a secret, so
     * this must NOT match. */
    const plainSha = crypto.createHash('sha256').update(email('hamza')).digest('hex');
    const blind = cryptoModule.blindIndex(keys, email('hamza'));
    assertTrue(plainSha !== blind, 'the index is not a plain SHA-256 of the email');

    // And a different key must produce a completely different index.
    const otherKeys = cryptoModule.createKeyRing(cryptoModule.generateMasterKey().toString('hex'));
    assertTrue(
      cryptoModule.blindIndex(otherKeys, email('hamza')) !== blind,
      'a different key gives a different index'
    );
  });

  await test('Every row carries a valid integrity MAC', async () => {
    const ids = await testCandidateIds();
    assertTrue(ids.length > 0, 'there are test rows to check');

    const [rows] = await db.query(
      `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
              email_ct, email_iv, email_blind_index, row_mac
         FROM candidates WHERE id IN (?)`,
      [ids]
    );
    for (const row of rows) {
      assertTrue(
        cryptoModule.macMatches(row.row_mac, candidateRowMac(row)),
        `candidate ${row.id} row_mac must verify`
      );
    }
  });

  await test('TAMPERING with a row is DETECTED (this is what the MAC is for)', async () => {
    /* Create a throwaway candidate, corrupt one byte of its ciphertext directly
     * in the database, and confirm the application notices.
     *
     * This is the test that justifies the MAC's existence. AES-CBC on its own is
     * malleable: without the MAC, this modification would decrypt to different
     * plaintext and nothing would complain. */
    const res = await submit({
      firstName: 'Tamper',
      lastName: 'Target',
      email: email('tamper'),
      fixture: 'sample-cv.pdf',
    });
    assertEqual(res.status, 201, 'the throwaway candidate was created');
    const victimId = res.body.candidateId;

    const [before] = await db.execute(
      'SELECT first_name_ct FROM candidates WHERE id = ?',
      [victimId]
    );
    const original = Buffer.from(before[0].first_name_ct);

    // Flip the low bit of the first byte. Minimal, surgical corruption.
    const corrupted = Buffer.from(original);
    corrupted[0] = corrupted[0] ^ 0x01;
    await db.execute('UPDATE candidates SET first_name_ct = ? WHERE id = ?', [
      corrupted,
      victimId,
    ]);

    /* Verify the MAC the way the reader does, and CRUCIALLY without decrypting
     * first - which is the whole point of encrypt-then-MAC. The raw fetch exists
     * for exactly this: a helper that decrypts eagerly cannot test corruption,
     * because it throws before the test gets to look at anything.
     *
     * The old version of this test called the admin API and checked that it
     * reported integrity_ok:false. That API no longer exists, so we check the
     * layer underneath - which is where the guarantee lives, and is the same
     * computation scripts/show-data.js performs on every read.
     *
     * Wrapped in try/finally so the row is restored even if an assertion fails.
     * Without that, a failure here leaves the database corrupted and every later
     * test that reads it fails too - which is exactly what happened the first time
     * this test was written. */
    try {
      const tampered = await fetchCandidateRaw(victimId);
      assertTrue(
        !cryptoModule.macMatches(tampered.row_mac, candidateRowMac(tampered)),
        'the stored MAC no longer matches the tampered ciphertext'
      );

      /* And note what encryption ALONE would not have caught. Either the value
       * now decrypts to something different, or the padding check happens to
       * fail - and which of the two you get is luck, not design. Neither outcome
       * is detected by the cipher; only the MAC detects it reliably. That is
       * precisely why AES-CBC needs one. */
      let silentlyUnchanged = false;
      try {
        silentlyUnchanged =
          cryptoModule.decryptField(keys, tampered.first_name_ct, tampered.first_name_iv) ===
          'Tamper';
      } catch {
        silentlyUnchanged = false; // threw - so certainly not unchanged
      }
      assertTrue(
        !silentlyUnchanged,
        'the tampered value did not silently decrypt back to the original'
      );
    } finally {
      await db.execute('UPDATE candidates SET first_name_ct = ? WHERE id = ?', [
        original,
        victimId,
      ]);
    }

    const restored = await fetchCandidateRaw(victimId);
    assertTrue(
      cryptoModule.macMatches(restored.row_mac, candidateRowMac(restored)),
      'restoring the byte makes the MAC verify again'
    );
    assertEqual(
      cryptoModule.decryptField(keys, restored.first_name_ct, restored.first_name_iv),
      'Tamper',
      'and the value decrypts correctly again'
    );
  });

  await test('show-data reports the tampering (the tool that actually reads rows)', async () => {
    /* With no admin API, `npm run db:show` is the read path - so it is the thing
     * that must surface an integrity failure. Corrupt a row, run the real script,
     * and check its output. */
    const res = await submit({
      firstName: 'Show',
      lastName: 'Data',
      email: email('showdata'),
      fixture: 'updated-cv.pdf',
    });
    assertEqual(res.status, 201, 'the throwaway candidate was created');
    const victimId = res.body.candidateId;

    const [before] = await db.execute('SELECT last_name_ct FROM candidates WHERE id = ?', [
      victimId,
    ]);
    const original = Buffer.from(before[0].last_name_ct);
    const corrupted = Buffer.from(original);
    corrupted[0] = corrupted[0] ^ 0xff;

    const dependencyNodeModules = path.dirname(
      path.dirname(require.resolve('mysql2/package.json'))
    );
    const runShowData = async () => {
      const result = await execConfiguredNode(['scripts/show-data.js'], {
        projectRoot: config.projectRoot,
        cwd: config.projectRoot,
        app: getAllConfigValues('app'),
        env: { ...process.env, NODE_PATH: dependencyNodeModules },
        timeout: 60_000,
        maxBuffer: 4 * 1024 * 1024,
      });
      return result.stdout;
    };

    // try/finally again: a failed assertion must not leave the row corrupted.
    try {
      await db.execute('UPDATE candidates SET last_name_ct = ? WHERE id = ?', [
        corrupted,
        victimId,
      ]);
      assertContains(
        await runShowData(),
        'FAILED',
        'db:show marks the row as an integrity failure'
      );
    } finally {
      await db.execute('UPDATE candidates SET last_name_ct = ? WHERE id = ?', [
        original,
        victimId,
      ]);
    }

    assertTrue(
      !(await runShowData()).includes('FAILED'),
      'and reports OK again once restored'
    );
  });

  await test('The file on disk has NO recognisable PDF/DOCX signature left', async () => {
    const [rows] = await db.execute('SELECT stored_filename FROM resumes WHERE id = ?', [
      hamzaResumeId,
    ]);
    const blob = await fsp.readFile(path.join(config.upload.dir, rows[0].stored_filename));

    // fileSignature.js identified this as a PDF on the way in. After encryption
    // there must be nothing left to identify.
    assertTrue(
      blob.subarray(0, 5).toString('ascii') !== '%PDF-',
      'the PDF magic header is gone'
    );
    assertTrue(
      !blob.includes(Buffer.from('word/document.xml')),
      'no DOCX marker is present'
    );
    // But OUR format marker must be.
    assertTrue(cryptoModule.looksEncrypted(blob), 'our encrypted-format magic header is present');
    assertEqual(blob.subarray(0, 5).toString('ascii'), 'CVENC', 'magic bytes are "CVENC"');
  });

  await test('Encrypted files are larger by exactly the expected overhead', async () => {
    const [rows] = await db.execute(
      'SELECT file_size_bytes, encrypted_size_bytes FROM resumes WHERE id = ?',
      [hamzaResumeId]
    );
    const plain = rows[0].file_size_bytes;
    const enc = rows[0].encrypted_size_bytes;

    /* 6 bytes magic + 16 IV + 32 HMAC = 54 fixed, plus PKCS#7 padding of 1..16
     * bytes to reach a multiple of the 16-byte AES block. So the overhead is
     * always between 55 and 70 bytes. */
    const overhead = enc - plain;
    assertTrue(
      overhead >= 55 && overhead <= 70,
      `overhead should be 55-70 bytes, got ${overhead}`
    );
    assertEqual((enc - 54) % 16, 0, 'the ciphertext length is a multiple of the AES block size');
  });

  await test('A tampered FILE is REFUSED, not returned corrupted', async () => {
    /* Reworked from an HTTP download test - there is no download endpoint any
     * more. It now exercises storage.readDecryptedFile, which is the single code
     * path every reader uses: scripts/decrypt-file.js, show-data.js, and any
     * future tool. Testing the layer the guarantee lives in is more durable than
     * testing one caller of it. */
    const storage = require('../src/storage');
    const [rows] = await db.execute(
      'SELECT stored_filename, file_mac FROM resumes WHERE id = ?',
      [hamzaResumeId]
    );
    const filePath = path.join(config.upload.dir, rows[0].stored_filename);
    const original = await fsp.readFile(filePath);

    // Corrupt a byte inside the ciphertext body (past the magic and the IV).
    const corrupted = Buffer.from(original);
    corrupted[40] = corrupted[40] ^ 0xff;
    await fsp.writeFile(filePath, corrupted);

    let threw = false;
    let message = '';
    try {
      await storage.readDecryptedFile(rows[0].stored_filename, rows[0].file_mac);
    } catch (err) {
      threw = true;
      message = err.message;
    }
    // It must refuse. Returning bytes we cannot vouch for would be worse than an error.
    assertTrue(threw, 'reading a tampered file throws instead of returning it');
    assertContains(message.toLowerCase(), 'integrity', 'the reason given mentions integrity');

    // Restore, and confirm it reads cleanly again.
    await fsp.writeFile(filePath, original);
    const recovered = await storage.readDecryptedFile(
      rows[0].stored_filename,
      rows[0].file_mac
    );
    const source = await fsp.readFile(path.join(FIXTURES, 'sample-cv.pdf'));
    assertTrue(recovered.equals(source), 'restoring the file makes it readable again');
  });

  await test('A truncated file is detected', async () => {
    const [rows] = await db.execute('SELECT stored_filename FROM resumes WHERE id = ?', [
      hamzaResumeId,
    ]);
    const filePath = path.join(config.upload.dir, rows[0].stored_filename);
    const original = await fsp.readFile(filePath);

    // Chop off the last 100 bytes, which destroys the trailing HMAC.
    await fsp.writeFile(filePath, original.subarray(0, original.length - 100));

    let threw = false;
    try {
      cryptoModule.decryptFile(keys, await fsp.readFile(filePath));
    } catch {
      threw = true;
    }
    assertTrue(threw, 'decrypting a truncated file throws rather than returning garbage');

    await fsp.writeFile(filePath, original);
  });

  await test('The WRONG key cannot decrypt anything', async () => {
    const wrongKeys = cryptoModule.createKeyRing(cryptoModule.generateMasterKey().toString('hex'));

    const [rows] = await db.execute(
      'SELECT email_ct, email_iv, stored_filename FROM candidates c JOIN resumes r ON r.candidate_id = c.id WHERE c.id = ? LIMIT 1',
      [hamzaCandidateId]
    );

    /* A field MAY decrypt to garbage rather than throwing - CBC has no built-in
     * authentication, which is precisely why we add an HMAC. So the assertion is
     * that it does not produce the CORRECT value, whether it throws or not. */
    let fieldResult = null;
    try {
      fieldResult = cryptoModule.decryptField(wrongKeys, rows[0].email_ct, rows[0].email_iv);
    } catch {
      fieldResult = '(threw)';
    }
    assertTrue(fieldResult !== email('hamza'), 'the wrong key does not recover the email');

    // The FILE, however, must always throw - because its HMAC is checked first.
    // This is the practical difference the MAC makes.
    const blob = await fsp.readFile(path.join(config.upload.dir, rows[0].stored_filename));
    let fileThrew = false;
    try {
      cryptoModule.decryptFile(wrongKeys, blob);
    } catch {
      fileThrew = true;
    }
    assertTrue(fileThrew, 'the wrong key is rejected outright for files (HMAC checked first)');
  });

  await test('MySQL can decrypt what Node encrypted (DB-level decryption works)', async () => {
    /* The requirement that shaped the whole design: being able to read the data
     * with plain SQL. This proves the interop is genuine, on real stored rows. */
    const derivedKeyHex = cryptoModule.encryptionKeyHex(keys);

    // MUST set the mode. MySQL defaults to aes-128-ecb, which is both weaker and
    // incompatible with what we wrote.
    await db.query("SET block_encryption_mode = 'aes-256-cbc'");

    const [rows] = await db.execute(
      `SELECT id,
              CAST(AES_DECRYPT(first_name_ct, UNHEX(?), first_name_iv) AS CHAR CHARACTER SET utf8mb4) AS first_name,
              CAST(AES_DECRYPT(email_ct,      UNHEX(?), email_iv)      AS CHAR CHARACTER SET utf8mb4) AS email
         FROM candidates WHERE id = ?`,
      [derivedKeyHex, derivedKeyHex, hamzaCandidateId]
    );

    const person = await fetchCandidate(hamzaCandidateId);
    assertEqual(rows[0].first_name, person.firstName, 'MySQL decrypted the name correctly');
    assertEqual(rows[0].email, person.email, 'MySQL decrypted the email correctly');
  });

  await test('MySQL decryption returns nothing useful WITHOUT the correct block mode', async () => {
    /* The trap worth having a test for. MySQL's default is aes-128-ecb: it ignores
     * the IV and uses a 128-bit key. Anyone following a tutorial that omits the
     * SET gets NULL or garbage and no clue why. */
    const derivedKeyHex = cryptoModule.encryptionKeyHex(keys);
    await db.query("SET block_encryption_mode = 'aes-128-ecb'");

    const [rows] = await db.execute(
      `SELECT CAST(AES_DECRYPT(email_ct, UNHEX(?), email_iv) AS CHAR) AS email
         FROM candidates WHERE id = ?`,
      [derivedKeyHex, hamzaCandidateId]
    );
    assertTrue(
      rows[0].email !== email('hamza'),
      'with the wrong block mode MySQL does not recover the value'
    );

    // Put it back so nothing later in the session is affected.
    await db.query("SET block_encryption_mode = 'aes-256-cbc'");
  });

  await test('A Unicode value survives MySQL-side decryption too', async () => {
    const derivedKeyHex = cryptoModule.encryptionKeyHex(keys);
    await db.query("SET block_encryption_mode = 'aes-256-cbc'");

    const idx = cryptoModule.blindIndex(keys, email('urdu'));
    const [rows] = await db.execute(
      `SELECT CAST(AES_DECRYPT(first_name_ct, UNHEX(?), first_name_iv)
                   AS CHAR CHARACTER SET utf8mb4) AS first_name
         FROM candidates WHERE email_blind_index = ?`,
      [derivedKeyHex, idx]
    );
    assertTrue(rows.length === 1, 'found the Unicode candidate via the blind index');
    /* Note the CHARACTER SET utf8mb4 on the CAST. Without it MySQL returns the
     * bytes as binary and Urdu comes back as mojibake - the plaintext was UTF-8
     * encoded before encryption, so it must be decoded as UTF-8 after. */
    assertEqual(rows[0].first_name, 'محمد', 'MySQL returned the Urdu name correctly');
  });

  await test('Sub-keys are cryptographically separate (HKDF key separation)', async () => {
    /* Each purpose gets its own derived key. If two of them were equal, the whole
     * point of key separation would be lost - and it is the kind of mistake that
     * is invisible until someone audits it. */
    const seen = new Set();
    for (const name of ['encryption', 'blindIndex', 'mac', 'fingerprint']) {
      const hex = keys[name].toString('hex');
      assertEqual(keys[name].length, 32, `${name} sub-key is 32 bytes`);
      assertTrue(!seen.has(hex), `${name} sub-key must differ from the others`);
      seen.add(hex);
    }
    assertEqual(seen.size, 4, 'all four sub-keys are distinct');
  });

  await test('The stored file is recoverable by the decrypt-file tool path', async () => {
    // Exercises the same code path scripts/decrypt-file.js uses, so a broken
    // recovery tool is caught by the suite rather than discovered in an emergency.
    const storage = require('../src/storage');
    const [rows] = await db.execute(
      'SELECT stored_filename, file_mac, content_fingerprint FROM resumes WHERE id = ?',
      [hamzaResumeId]
    );
    const plaintext = await storage.readDecryptedFile(rows[0].stored_filename, rows[0].file_mac);
    const original = await fsp.readFile(path.join(FIXTURES, 'sample-cv.pdf'));

    assertTrue(plaintext.equals(original), 'recovered file is byte-identical to the original');
    assertEqual(
      storage.fingerprint(plaintext),
      rows[0].content_fingerprint,
      'the content fingerprint matches what was recorded at upload'
    );
    // And the recovered bytes are a real PDF again.
    assertEqual(plaintext.subarray(0, 5).toString('ascii'), '%PDF-', 'it is a valid PDF again');
  });

  /* =====================================================================
   * Wrap up
   * ================================================================== */
  await test('The complete audit chain and audited submission references verify', async () => {
    const audit = require('../src/audit');
    const appDb = require('../src/db');
    try {
      const verification = await audit.verifyChain();
      assertTrue(
        verification.ok,
        `audit verification reported: ${verification.problems
          .map((problem) => problem.kind)
          .join(', ')}`
      );
    } finally {
      await appDb.close().catch(() => {});
    }
  });

  section('Cleanup');
  const removed = await cleanup();
  console.log(`  Removed ${removed} test file(s) and all e2etest.* rows.`);

  await db.end();

  const total = results.passed + results.failed;
  console.log(`\n${BOLD}=============================================${RESET}`);
  console.log(
    `${BOLD}RESULT: ${results.passed}/${total} passed${RESET}` +
      (results.failed > 0 ? `  ${RED}(${results.failed} failed)${RESET}` : `  ${GREEN}- all green${RESET}`)
  );
  console.log(`${BOLD}=============================================${RESET}`);

  if (results.failed > 0) {
    console.log(`\n${RED}Failures:${RESET}`);
    results.failures.forEach((f, i) => {
      console.log(`  ${i + 1}. ${f.description}`);
      console.log(`     ${DIM}${f.message}${RESET}`);
    });
    console.log('');
    process.exitCode = 1;
  } else {
    console.log('');
  }
}

run().catch(async (err) => {
  console.error('\nThe test runner itself crashed:', err);
  if (db) await db.end().catch(() => {});
  process.exit(1);
});
