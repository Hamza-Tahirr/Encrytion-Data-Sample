#!/usr/bin/env node
/**
 * Live, non-destructive verification of the web account's SQL boundary.
 *
 * Positive writes happen inside one transaction and are rolled back. Forbidden
 * statements either target no rows or a deliberately nonexistent table, so even
 * an unexpected privilege cannot delete/replace live data.
 */

'use strict';

const crypto = require('node:crypto');
const mysql = require('mysql2/promise');
const config = require('../src/config');
const { verifyLeastPrivilegeGrants } = require('../src/db');

const EXPECTED_DENIALS = new Set([
  'ER_TABLEACCESS_DENIED_ERROR',
  'ER_DBACCESS_DENIED_ERROR',
  'ER_SPECIFIC_ACCESS_DENIED_ERROR',
  'ER_ACCESS_DENIED_ERROR',
]);

async function mustBeDenied(connection, label, sql) {
  try {
    await connection.query(sql);
  } catch (err) {
    if (EXPECTED_DENIALS.has(err.code)) {
      console.log(`PASS  denied ${label}`);
      return;
    }
    throw new Error(`${label} failed for an unexpected reason (${err.code}): ${err.message}`);
  }
  throw new Error(`${label} unexpectedly succeeded`);
}

async function main() {
  if (config.db.user !== 'cv_app') {
    throw new Error(
      `Refusing to test "${config.db.user}". DB_USER must be the restricted cv_app account.`
    );
  }

  const connection = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    database: config.db.database,
    multipleStatements: false,
  });

  let transactionOpen = false;
  try {
    await verifyLeastPrivilegeGrants(connection);
    console.log('PASS  SHOW GRANTS exactly matches the application allowlist');

    await connection.beginTransaction();
    transactionOpen = true;

    await connection.query('SELECT id FROM candidates LIMIT 1');
    await connection.query('SELECT id FROM resumes LIMIT 1');
    await connection.query('SELECT seq FROM audit_log LIMIT 1');
    await connection.query('SELECT last_seq FROM audit_chain_head WHERE id = 1');
    await connection.query('SELECT candidate_id FROM v_candidate_submissions LIMIT 1');
    console.log('PASS  required SELECT operations');

    const marker = crypto.randomBytes(32).toString('hex');
    const block = crypto.randomBytes(16);
    const [candidate] = await connection.execute(
      `INSERT INTO candidates
         (first_name_ct, first_name_iv, last_name_ct, last_name_iv,
          email_ct, email_iv, email_blind_index, row_mac)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [block, block, block, block, block, block, marker, marker]
    );
    await connection.execute(
      'UPDATE candidates SET updated_at = updated_at WHERE id = ?',
      [candidate.insertId]
    );
    await connection.execute(
      `INSERT INTO resumes
         (candidate_id, original_filename_ct, original_filename_iv,
          stored_filename, file_extension, mime_type, file_size_bytes,
          encrypted_size_bytes, content_fingerprint, file_mac, row_mac)
       VALUES (?, ?, ?, ?, 'pdf', 'application/pdf', 1, 1, ?, ?, ?)`,
      [
        candidate.insertId,
        block,
        block,
        `permission-probe-${marker.slice(0, 16)}.pdf`,
        marker,
        marker,
        marker,
      ]
    );
    const [[{ nextSeq }]] = await connection.query(
      'SELECT COALESCE(MAX(seq), 0) + 1000000 AS nextSeq FROM audit_log'
    );
    await connection.execute(
      `INSERT INTO audit_log
         (seq, event_type, outcome, row_mac, prev_hash, entry_hash)
       VALUES (?, 'security.permission_probe', 'ok', ?, ?, ?)`,
      [nextSeq, marker, marker, marker]
    );
    await connection.query(
      'UPDATE audit_chain_head SET updated_at = updated_at WHERE id = 1'
    );
    console.log('PASS  required INSERT/UPDATE operations (transactional probe)');

    await connection.rollback();
    transactionOpen = false;
    console.log('PASS  positive write probes rolled back');

    await mustBeDenied(
      connection,
      'DELETE on candidates',
      'DELETE FROM candidates WHERE 1 = 0'
    );
    await mustBeDenied(
      connection,
      'DELETE on resumes',
      'DELETE FROM resumes WHERE 1 = 0'
    );
    await mustBeDenied(
      connection,
      'UPDATE on resumes',
      'UPDATE resumes SET uploaded_at = uploaded_at WHERE 1 = 0'
    );
    await mustBeDenied(
      connection,
      'UPDATE on audit_log',
      'UPDATE audit_log SET occurred_at = occurred_at WHERE 1 = 0'
    );
    await mustBeDenied(
      connection,
      'DELETE on audit_log',
      'DELETE FROM audit_log WHERE 1 = 0'
    );
    await mustBeDenied(
      connection,
      'INSERT on audit_chain_head',
      `INSERT INTO audit_chain_head
         (id, last_seq, last_entry_hash, head_mac)
       VALUES (2, 0, REPEAT('0', 64), '')`
    );
    await mustBeDenied(
      connection,
      'DROP TABLE',
      'DROP TABLE IF EXISTS __cv_permission_probe_never_created'
    );
    await mustBeDenied(
      connection,
      'TRUNCATE TABLE',
      'TRUNCATE TABLE __cv_permission_probe_never_created'
    );
    await mustBeDenied(
      connection,
      'ALTER TABLE',
      'ALTER TABLE __cv_permission_probe_never_created ADD COLUMN x INT'
    );
    await mustBeDenied(
      connection,
      'CREATE TEMPORARY TABLE',
      'CREATE TEMPORARY TABLE __cv_permission_probe_never_created (id INT)'
    );
    await mustBeDenied(
      connection,
      'read mysql.user',
      'SELECT User FROM mysql.user LIMIT 0'
    );

    console.log('\nleast-privilege-test: all required operations work; destructive/DDL access denied');
  } finally {
    if (transactionOpen) await connection.rollback().catch(() => {});
    await connection.end().catch(() => {});
    /* src/db.js created its pool when we imported the grant verifier. It has not
     * been used, but close it so this one-shot test never hangs. */
    await require('../src/db').close().catch(() => {});
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`least-privilege-test FAILED: ${err.message}`);
    process.exitCode = 1;
  });
}

module.exports = { main };
