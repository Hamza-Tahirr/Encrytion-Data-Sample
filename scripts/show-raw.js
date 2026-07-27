/**
 * scripts/show-raw.js
 * ---------------------------------------------------------------------------
 *   npm run db:raw
 *
 * Shows what MySQL ACTUALLY stores - the raw ciphertext, exactly as it sits on
 * disk in the database files.
 *
 * This is the script that makes encryption real rather than theoretical. Run it
 * alongside `npm run db:show` (which decrypts through the application) and the
 * contrast is the whole point of the feature: the same rows, unreadable here,
 * readable there, and the only difference is possession of the key.
 *
 * It deliberately does NOT decrypt anything. Every byte printed is what an
 * attacker with a stolen copy of the database would see.
 */

'use strict';

const mysql = require('mysql2/promise');
const config = require('../src/config');
const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const CYAN = '\x1b[36m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

function heading(text) {
  console.log(`\n${BOLD}${CYAN}${text}${RESET}`);
  console.log(`${DIM}${'-'.repeat(Math.min(text.length, 78))}${RESET}`);
}

/** Format a Buffer as spaced hex, truncated so the terminal stays readable. */
function hex(buffer, maxBytes = 24) {
  if (!buffer) return '(null)';
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const shown = buf.subarray(0, maxBytes);
  const out = [...shown].map((b) => b.toString(16).padStart(2, '0')).join(' ');
  return buf.length > maxBytes ? `${out} ... (${buf.length} bytes total)` : out;
}

/**
 * Show what the bytes look like if you naively try to read them as text - which
 * is what a curious person opening the table in Workbench effectively does.
 */
function asText(buffer) {
  if (!buffer) return '(null)';
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  return (
    buf
      .subarray(0, 40)
      .toString('utf8')
      // Replace anything unprintable with a dot, the way a hex editor does.
      .replace(/[^\x20-\x7E]/g, '.') + (buf.length > 40 ? '...' : '')
  );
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
    console.log(`\n${BOLD}What MySQL actually stores${RESET}`);
    console.log(
      `${DIM}No decryption happens in this script. This is exactly what someone`
    );
    console.log(`with a stolen copy of your database would see.${RESET}`);

    /* --- candidates ---------------------------------------------------- */
    const [candidates] = await conn.query(
      `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
              email_ct, email_iv, email_blind_index, row_mac, created_at
         FROM candidates ORDER BY id LIMIT 5`
    );

    heading('TABLE: candidates    (raw, as stored)');

    if (candidates.length === 0) {
      console.log('  (empty - submit a CV, or run: npm run db:seed)');
    } else {
      for (const row of candidates) {
        console.log(`\n  ${BOLD}id = ${row.id}${RESET}   ${DIM}created ${row.created_at.toISOString()}${RESET}`);
        console.log(`    first_name_ct  ${hex(row.first_name_ct)}`);
        console.log(`      as text      ${DIM}"${asText(row.first_name_ct)}"${RESET}`);
        console.log(`    first_name_iv  ${hex(row.first_name_iv)}   ${DIM}(the IV - not secret)${RESET}`);
        console.log(`    last_name_ct   ${hex(row.last_name_ct)}`);
        console.log(`    email_ct       ${hex(row.email_ct)}`);
        console.log(`      as text      ${DIM}"${asText(row.email_ct)}"${RESET}`);
        console.log(`    blind_index    ${row.email_blind_index.slice(0, 32)}...`);
        console.log(`    row_mac        ${row.row_mac.slice(0, 32)}...`);
      }
    }

    /* --- resumes -------------------------------------------------------- */
    const [resumes] = await conn.query(
      `SELECT id, candidate_id, original_filename_ct, original_filename_iv,
              stored_filename, file_extension, mime_type,
              file_size_bytes, encrypted_size_bytes, content_fingerprint
         FROM resumes ORDER BY id LIMIT 5`
    );

    heading('TABLE: resumes    (raw, as stored)');

    if (resumes.length === 0) {
      console.log('  (empty)');
    } else {
      for (const row of resumes) {
        console.log(`\n  ${BOLD}id = ${row.id}${RESET}  candidate_id = ${row.candidate_id}`);
        console.log(`    original_filename_ct  ${hex(row.original_filename_ct)}`);
        console.log(`      as text             ${DIM}"${asText(row.original_filename_ct)}"${RESET}`);
        console.log(`    ${GREEN}stored_filename       ${row.stored_filename}${RESET}`);
        console.log(`    ${GREEN}file_extension        ${row.file_extension}${RESET}`);
        console.log(`    ${GREEN}mime_type             ${row.mime_type}${RESET}`);
        console.log(`    ${GREEN}file_size_bytes       ${row.file_size_bytes}  (plaintext)${RESET}`);
        console.log(
          `    ${GREEN}encrypted_size_bytes  ${row.encrypted_size_bytes}  ` +
            `(+${row.encrypted_size_bytes - row.file_size_bytes} overhead)${RESET}`
        );
        console.log(`    content_fingerprint   ${row.content_fingerprint.slice(0, 32)}...`);
      }

      console.log(
        `\n  ${DIM}Columns in ${GREEN}green${RESET}${DIM} are intentionally NOT encrypted:`
      );
      console.log(`  the stored filename is random bytes we generated, and the type and`);
      console.log(`  size reveal nothing about the person - while remaining queryable.${RESET}`);
    }

    /* --- a file on disk -------------------------------------------------- */
    if (resumes.length > 0) {
      heading('A FILE ON DISK    (raw, as stored)');

      const fs = require('node:fs');
      const path = require('node:path');
      const target = resumes[0];
      const filePath = path.join(config.upload.dir, target.stored_filename);

      if (!fs.existsSync(filePath)) {
        console.log(`  (${target.stored_filename} is not on disk)`);
      } else {
        const blob = fs.readFileSync(filePath);
        console.log(`\n  ${BOLD}${target.stored_filename}${RESET}  (${blob.length} bytes)\n`);

        console.log(`  ${BOLD}Layout:${RESET}`);
        console.log(`    bytes 0-5      magic       ${hex(blob.subarray(0, 6))}   "${blob.subarray(0, 5).toString('ascii')}"`);
        console.log(`    bytes 6-21     IV          ${hex(blob.subarray(6, 22), 16)}`);
        console.log(`    bytes 22..     ciphertext  ${hex(blob.subarray(22, 46))}`);
        console.log(`    last 32 bytes  HMAC        ${hex(blob.subarray(blob.length - 32), 12)}`);

        console.log(`\n  ${BOLD}First 64 bytes read as text:${RESET}`);
        console.log(`    ${DIM}"${asText(blob.subarray(0, 64))}"${RESET}`);

        /* The demonstration that matters: the file's own magic bytes are gone.
         * fileSignature.js could not identify this as a DOCX, and neither can
         * Word - which is exactly the intent. */
        const isDocx = blob.includes(Buffer.from('word/document.xml'));
        const isPdfHeader = blob.subarray(0, 5).toString() === '%PDF-';
        console.log(`\n  ${BOLD}Can anything identify the original file type?${RESET}`);
        console.log(`    contains "word/document.xml" : ${isDocx ? 'YES' : `${GREEN}no${RESET}`}`);
        console.log(`    starts with "%PDF-"          : ${isPdfHeader ? 'YES' : `${GREEN}no${RESET}`}`);
        console.log(
          `    ${DIM}The original format signature is gone. Opening this file in Word or`
        );
        console.log(`    a PDF reader gives nothing but an error.${RESET}`);
      }
    }

    /* --- the point ------------------------------------------------------- */
    heading('THE POINT');
    console.log(`  ${BOLD}Same rows, two views:${RESET}`);
    console.log(`    npm run db:raw    ${DIM}<- this. Ciphertext. What a thief gets.${RESET}`);
    console.log(`    npm run db:show   ${DIM}<- decrypted, through the app. What you get.${RESET}`);
    console.log(`\n  The only difference between the two is possession of ENCRYPTION_KEY.`);
    console.log(
      `\n  ${YELLOW}Which is why losing that key means losing the data, permanently.${RESET}`
    );
    console.log(
      `  ${YELLOW}A 256-bit key has 2^256 possibilities - more than there are atoms in`
    );
    console.log(`  the observable universe. Nobody brute-forces it, including you.${RESET}`);

    console.log(
      `\n  ${DIM}To decrypt inside MySQL Workbench instead: npm run keygen -- --show${RESET}\n`
    );
  } finally {
    await conn.end();
  }
}

main().catch((err) => {
  console.error('\nFailed:', err.code || '', err.message);
  process.exit(1);
});
