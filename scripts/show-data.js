/**
 * scripts/show-data.js
 * ---------------------------------------------------------------------------
 *   npm run db:show
 *
 * Prints the two tables and the join between them, DECRYPTED and readable.
 *
 * Run `npm run db:raw` straight afterwards to see the same rows as MySQL
 * actually stores them. The contrast between the two outputs is the clearest
 * possible demonstration of what encryption at rest is doing for you.
 *
 * NOTE WHAT THIS SCRIPT CANNOT DO ANYMORE. The pre-encryption version could ask
 * MySQL to sort by name, filter with LIKE, and build a full name with CONCAT. All
 * of that is now impossible in SQL - the columns hold ciphertext. Every readable
 * value below was decrypted here, in JavaScript, after the query returned. That
 * shift of work from the database to the application is the defining consequence
 * of encrypting a column.
 */

'use strict';

const mysql = require('mysql2/promise');
const config = require('../src/config');
const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const CYAN = '\x1b[36m';
const RED = '\x1b[31m';
const RESET = '\x1b[0m';

const keys = config.encryption.keys;

function heading(text) {
  console.log(`\n${BOLD}${CYAN}${text}${RESET}`);
  console.log(`${DIM}${'-'.repeat(Math.min(text.length, 78))}${RESET}`);
}

function bytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(2)} MB`;
}

/** MySQL DATETIME -> "26 Jul 2026, 14:17" */
function when(value) {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? String(value)
    : d.toLocaleString(undefined, {
        day: '2-digit', month: 'short', year: 'numeric',
        hour: '2-digit', minute: '2-digit',
      });
}

/** Decrypt one field, turning a failure into a visible marker rather than a crash. */
function safeDecrypt(ct, iv) {
  try {
    return cryptoModule.decryptField(keys, ct, iv);
  } catch (err) {
    return `${RED}[DECRYPT FAILED]${RESET}`;
  }
}

/* Must match src/routes/submissions.js. */
function candidateRowMac(row) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    row.email_blind_index,
    row.first_name_iv, row.first_name_ct,
    row.last_name_iv, row.last_name_ct,
    row.email_iv, row.email_ct,
  ]);
}

async function main() {
  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    database: config.db.database,
  });

  try {
    const [[server]] = await conn.query(
      'SELECT DATABASE() AS db, @@port AS port, CURRENT_USER() AS who'
    );
    console.log(
      `\n${DIM}Connected to ${server.db} on port ${server.port} as ${server.who}${RESET}`
    );
    console.log(`${DIM}Encryption: AES-256-CBC, decrypting in the application${RESET}`);

    /* --- Table 1 ------------------------------------------------------- */
    heading('TABLE: candidates    (one row per PERSON, decrypted here)');
    const [candidates] = await conn.query(
      `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
              email_ct, email_iv, email_blind_index, row_mac, created_at
         FROM candidates ORDER BY id`
    );

    if (candidates.length === 0) {
      console.log('  (empty - submit a CV, or run: npm run db:seed)');
    } else {
      console.table(
        candidates.map((c) => ({
          id: c.id,
          first_name: safeDecrypt(c.first_name_ct, c.first_name_iv),
          last_name: safeDecrypt(c.last_name_ct, c.last_name_iv),
          email: safeDecrypt(c.email_ct, c.email_iv),
          // Verifying the MAC on every read is the whole reason it exists. A row
          // whose MAC does not match has been changed outside the application.
          integrity: cryptoModule.macMatches(c.row_mac, candidateRowMac(c)) ? 'OK' : 'FAILED',
          created_at: when(c.created_at),
        }))
      );
    }

    /* --- Table 2 ------------------------------------------------------- */
    heading('TABLE: resumes    (one row per UPLOADED FILE)');
    const [resumes] = await conn.query(
      `SELECT id, candidate_id, original_filename_ct, original_filename_iv,
              stored_filename, file_extension, file_size_bytes,
              encrypted_size_bytes, uploaded_at
         FROM resumes ORDER BY id`
    );

    if (resumes.length === 0) {
      console.log('  (empty)');
    } else {
      console.table(
        resumes.map((r) => ({
          id: r.id,
          // The link back to candidates.id - the foreign key.
          candidate_id: r.candidate_id,
          original_filename: safeDecrypt(r.original_filename_ct, r.original_filename_iv),
          stored_as: r.stored_filename.slice(0, 22) + '...',
          size: bytes(r.file_size_bytes),
          // The on-disk size is larger: 6 bytes magic + 16 IV + 32 HMAC, plus
          // PKCS#7 padding up to the next 16-byte boundary.
          on_disk: bytes(r.encrypted_size_bytes),
          uploaded_at: when(r.uploaded_at),
        }))
      );
    }

    /* --- The join ------------------------------------------------------ */
    heading('THE JOIN: who sent what    (neither table can answer this alone)');
    const [joined] = await conn.query(
      `SELECT c.first_name_ct, c.first_name_iv, c.last_name_ct, c.last_name_iv,
              c.email_ct, c.email_iv,
              r.original_filename_ct, r.original_filename_iv,
              r.file_size_bytes, r.uploaded_at
         FROM candidates AS c
         JOIN resumes    AS r ON r.candidate_id = c.id
        ORDER BY r.uploaded_at DESC, r.id DESC`
    );
    /* The JOIN itself works exactly as it always did - it matches on
     * candidate_id, which is an unencrypted integer. Encryption does not
     * interfere with relationships between tables, only with reading and
     * searching the encrypted VALUES. Worth knowing: your schema design does not
     * have to change to accommodate it. */

    if (joined.length === 0) {
      console.log('  (nothing yet)');
    } else {
      console.table(
        joined.map((j) => {
          const file = safeDecrypt(j.original_filename_ct, j.original_filename_iv);
          return {
            person: `${safeDecrypt(j.first_name_ct, j.first_name_iv)} ${safeDecrypt(j.last_name_ct, j.last_name_iv)}`,
            email: safeDecrypt(j.email_ct, j.email_iv),
            file: file.length > 34 ? file.slice(0, 31) + '...' : file,
            size: bytes(j.file_size_bytes),
            uploaded: when(j.uploaded_at),
          };
        })
      );
    }

    /* --- One-to-many made visible -------------------------------------- */
    heading('HOW MANY CVs PER PERSON    (this is the one-to-many relationship)');
    const [counts] = await conn.query(
      `SELECT c.id, c.first_name_ct, c.first_name_iv, c.last_name_ct, c.last_name_iv,
              c.email_ct, c.email_iv,
              (SELECT COUNT(*) FROM resumes r WHERE r.candidate_id = c.id) AS cv_count
         FROM candidates AS c
        ORDER BY cv_count DESC, c.id`
    );
    /* COUNT still happens in SQL. Counting rows never needed to read the
     * encrypted values, so this is unaffected - a reminder that encryption only
     * costs you the operations that actually touch the protected data. */

    if (counts.length === 0) {
      console.log('  (nothing yet)');
    } else {
      console.table(
        counts.map((c) => ({
          id: c.id,
          person: `${safeDecrypt(c.first_name_ct, c.first_name_iv)} ${safeDecrypt(c.last_name_ct, c.last_name_iv)}`,
          email: safeDecrypt(c.email_ct, c.email_iv),
          cv_count: c.cv_count,
          note: c.cv_count > 1 ? '<-- sent more than one version' : '',
        }))
      );
    }

    /* --- Blind index demonstration -------------------------------------- */
    if (candidates.length > 0) {
      heading('THE BLIND INDEX: searching an encrypted column');

      const sample = safeDecrypt(candidates[0].email_ct, candidates[0].email_iv);
      const idx = cryptoModule.blindIndex(keys, sample);

      console.log(`  Looking up: ${BOLD}${sample}${RESET}`);
      console.log(`  ${DIM}HMAC-SHA256 of it -> ${idx}${RESET}\n`);

      const [found] = await conn.execute(
        'SELECT id FROM candidates WHERE email_blind_index = ?',
        [idx]
      );
      console.log(`  Matched candidate id: ${found.map((f) => f.id).join(', ') || '(none)'}`);
      console.log(
        `\n  ${DIM}An exact, indexed lookup on an encrypted column - and MySQL never saw`
      );
      console.log(`  the email address. That is what the blind index is for.`);
      console.log(
        `  Encrypting the column WITHOUT it would make this query impossible.${RESET}`
      );
    }

    /* --- Totals -------------------------------------------------------- */
    heading('TOTALS');
    const [[totals]] = await conn.query(
      `SELECT (SELECT COUNT(*) FROM candidates) AS people,
              (SELECT COUNT(*) FROM resumes)    AS files,
              (SELECT COALESCE(SUM(file_size_bytes), 0)      FROM resumes) AS plain_bytes,
              (SELECT COALESCE(SUM(encrypted_size_bytes), 0) FROM resumes) AS enc_bytes`
    );
    console.log(`  people           : ${totals.people}`);
    console.log(`  files            : ${totals.files}`);
    console.log(`  original size    : ${bytes(totals.plain_bytes)}`);
    console.log(
      `  encrypted on disk: ${bytes(totals.enc_bytes)}` +
        `  ${DIM}(+${totals.enc_bytes - totals.plain_bytes} bytes of headers, MACs and padding)${RESET}`
    );

    console.log(`\n${DIM}See the ciphertext MySQL really holds : npm run db:raw`);
    console.log(`Structure, indexes, foreign keys      : npm run db:check${RESET}\n`);
  } finally {
    await conn.end();
  }
}

main().catch((err) => {
  console.error('\nCould not read the database:', err.code || '', err.message);
  if (err.code === 'ECONNREFUSED') {
    console.error(`Is MySQL running? Check the port - yours is ${config.db.port}.`);
  }
  if (/ENCRYPTION_KEY/.test(err.message)) {
    console.error('\nThe encryption key is missing or wrong. Check the encrypted app vault.');
  }
  process.exit(1);
});
