/**
 * scripts/decrypt-file.js
 * ---------------------------------------------------------------------------
 * Decrypt one stored CV back to a normal, openable file.
 *
 *   npm run decrypt-file -- <stored_filename> [output_path]
 *   npm run decrypt-file -- --list
 *   npm run decrypt-file -- --all ./decrypted-out
 *
 * WHY THIS EXISTS. Once the files in uploads/ are encrypted you cannot simply
 * double-click one. That is the point, but it also means you need a deliberate,
 * auditable way to get a file back - for a disaster recovery, for responding to a
 * subject access request, or just to confirm the encryption is reversible.
 *
 * MySQL cannot do this: the files live on disk, and the format uses a 6-byte
 * magic header plus a trailing HMAC that AES_DECRYPT knows nothing about. So this
 * is the tool.
 *
 * It receives the key from the locally unlocked app vault, so it only works for someone
 * who already has the key.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

const keys = config.encryption.keys;

function bytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(2)} MB`;
}

async function connect() {
  return mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    database: config.db.database,
  });
}

/* ===========================================================================
 * --list
 * ======================================================================== */
async function list() {
  const conn = await connect();
  try {
    const [rows] = await conn.query(
      `SELECT r.id, r.stored_filename, r.original_filename_ct, r.original_filename_iv,
              r.file_size_bytes, r.encrypted_size_bytes, r.uploaded_at,
              c.email_ct, c.email_iv
         FROM resumes r
         JOIN candidates c ON c.id = r.candidate_id
        ORDER BY r.uploaded_at DESC`
    );

    if (rows.length === 0) {
      console.log('\nNo stored files.\n');
      return;
    }

    console.log(`\n${BOLD}Stored CV files${RESET}\n`);
    for (const r of rows) {
      const original = cryptoModule.decryptField(
        keys, r.original_filename_ct, r.original_filename_iv
      );
      const email = cryptoModule.decryptField(keys, r.email_ct, r.email_iv);
      const onDisk = fs.existsSync(path.join(config.upload.dir, r.stored_filename));

      console.log(`  ${BOLD}resume ${r.id}${RESET}  ${original}`);
      console.log(`    from        ${email}`);
      console.log(`    stored as   ${r.stored_filename}${onDisk ? '' : `  ${RED}(MISSING ON DISK)${RESET}`}`);
      console.log(
        `    size        ${bytes(r.file_size_bytes)} original, ` +
          `${bytes(r.encrypted_size_bytes)} encrypted`
      );
      console.log(`    ${DIM}npm run decrypt-file -- ${r.stored_filename}${RESET}\n`);
    }
  } finally {
    await conn.end();
  }
}

/* ===========================================================================
 * decrypt one file
 * ======================================================================== */
async function decryptOne(storedFilename, outputPath) {
  /* Go through storage.resolveStoredPath rather than joining the path here, so
   * the traversal guard applies to this tool too. A recovery script is exactly
   * the kind of place where someone eventually passes an unsanitised argument. */
  const storage = require('../src/storage');
  const inputPath = storage.resolveStoredPath(storedFilename);

  if (!fs.existsSync(inputPath)) {
    console.error(`\n${RED}Not found:${RESET} ${inputPath}\n`);
    console.error(`See what exists:  npm run decrypt-file -- --list\n`);
    process.exit(1);
  }

  const blob = await fsp.readFile(inputPath);

  if (!cryptoModule.looksEncrypted(blob)) {
    console.error(
      `\n${YELLOW}This file is not encrypted${RESET} - the magic header is missing.\n` +
        `It is probably a plaintext file from before encryption was enabled. ` +
        `Just copy it.\n`
    );
    process.exit(1);
  }

  /* decryptFile verifies the HMAC BEFORE decrypting, and throws if it fails.
   * We let that error surface with its own message rather than wrapping it -
   * "integrity check FAILED" is precisely what the operator needs to read. */
  let plaintext;
  try {
    plaintext = cryptoModule.decryptFile(keys, blob);
  } catch (err) {
    console.error(`\n${RED}${err.message}${RESET}\n`);
    process.exit(1);
  }

  /* Look the row up so we can name the output sensibly and cross-check the
   * fingerprint. Not required to decrypt - the file is self-contained - but it
   * turns a bare recovery into a verified one. */
  let suggestedName = storedFilename.replace(/^\d{4}-\d{2}-\d{2}_[0-9a-f]{32}/, 'decrypted');
  let fingerprintOk = null;

  const conn = await connect();
  try {
    const [rows] = await conn.execute(
      `SELECT original_filename_ct, original_filename_iv, content_fingerprint, file_size_bytes
         FROM resumes WHERE stored_filename = ?`,
      [storedFilename]
    );
    if (rows.length > 0) {
      suggestedName = cryptoModule.decryptField(
        keys, rows[0].original_filename_ct, rows[0].original_filename_iv
      );
      fingerprintOk =
        cryptoModule.contentFingerprint(keys, plaintext) === rows[0].content_fingerprint;
      if (plaintext.length !== rows[0].file_size_bytes) {
        console.error(
          `\n${RED}Size mismatch: decrypted ${plaintext.length} bytes but the database ` +
            `records ${rows[0].file_size_bytes}.${RESET}\n`
        );
        process.exit(1);
      }
    }
  } finally {
    await conn.end();
  }

  // Strip anything that could escape the output directory or break the OS.
  const safeName = suggestedName.replace(/[/\\:*?"<>|\0]/g, '_');
  const finalPath = outputPath
    ? outputPath
    : path.join(process.cwd(), 'decrypted', safeName);

  await fsp.mkdir(path.dirname(finalPath), { recursive: true });

  // 'wx' so we never silently clobber an existing file.
  const handle = await fsp.open(finalPath, 'wx').catch((err) => {
    if (err.code === 'EEXIST') {
      console.error(`\n${RED}Refusing to overwrite:${RESET} ${finalPath}\n`);
      process.exit(1);
    }
    throw err;
  });
  try {
    await handle.writeFile(plaintext);
    await handle.sync();
  } finally {
    await handle.close();
  }

  console.log(`\n${GREEN}${BOLD}Decrypted.${RESET}`);
  console.log(`  from  ${inputPath}`);
  console.log(`  to    ${finalPath}`);
  console.log(`  size  ${bytes(plaintext.length)}`);
  console.log(`  HMAC integrity check    ${GREEN}passed${RESET}`);
  if (fingerprintOk !== null) {
    console.log(
      `  content fingerprint     ${fingerprintOk ? `${GREEN}matches the database${RESET}` : `${RED}MISMATCH${RESET}`}`
    );
  }
  console.log(
    `\n${YELLOW}This file is now PLAINTEXT on your disk. Delete it when you are done` +
      ` with it - it is exactly the exposure the encryption exists to prevent.${RESET}\n`
  );
}

/* ===========================================================================
 * --all
 * ======================================================================== */
async function decryptAll(outputDir) {
  const target = outputDir || path.join(process.cwd(), 'decrypted');
  await fsp.mkdir(target, { recursive: true });

  const conn = await connect();
  let rows;
  try {
    [rows] = await conn.query(
      `SELECT id, stored_filename, original_filename_ct, original_filename_iv
         FROM resumes ORDER BY id`
    );
  } finally {
    await conn.end();
  }

  console.log(`\n${BOLD}Decrypting ${rows.length} file(s) to ${target}${RESET}\n`);

  let done = 0;
  let failed = 0;
  for (const row of rows) {
    const inputPath = path.join(config.upload.dir, row.stored_filename);
    if (!fs.existsSync(inputPath)) {
      console.log(`  ${RED}missing${RESET}  ${row.stored_filename}`);
      failed += 1;
      continue;
    }
    try {
      const plaintext = cryptoModule.decryptFile(keys, await fsp.readFile(inputPath));
      const original = cryptoModule.decryptField(
        keys, row.original_filename_ct, row.original_filename_iv
      );
      // Prefix with the row id so two people who both sent "cv.pdf" do not
      // collide in the output folder.
      const safeName = `${row.id}_${original}`.replace(/[/\\:*?"<>|\0]/g, '_');
      await fsp.writeFile(path.join(target, safeName), plaintext);
      console.log(`  ${GREEN}ok${RESET}       ${safeName}  (${bytes(plaintext.length)})`);
      done += 1;
    } catch (err) {
      console.log(`  ${RED}failed${RESET}   ${row.stored_filename}: ${err.message}`);
      failed += 1;
    }
  }

  console.log(`\n  ${done} decrypted, ${failed} failed.`);
  console.log(
    `\n${YELLOW}${target} now contains every CV in PLAINTEXT. Treat that folder as` +
      ` seriously as the database itself, and delete it when you are finished.${RESET}\n`
  );
}

/* ===========================================================================
 * main
 * ======================================================================== */
async function main() {
  const args = process.argv.slice(2);

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(`
${BOLD}Decrypt stored CV files${RESET}

  npm run decrypt-file -- --list                    what is stored
  npm run decrypt-file -- <stored_filename>         one file -> ./decrypted/
  npm run decrypt-file -- <stored_filename> out.pdf one file -> a chosen path
  npm run decrypt-file -- --all [output_dir]        everything

Get the stored filename from --list, from npm run db:show, or from the
stored_filename column in the resumes table.
`);
    return;
  }

  if (args[0] === '--list') return list();
  if (args[0] === '--all') return decryptAll(args[1]);
  return decryptOne(args[0], args[1]);
}

main().catch((err) => {
  console.error(`\n${RED}Failed:${RESET} ${err.message}\n`);
  process.exit(1);
});
