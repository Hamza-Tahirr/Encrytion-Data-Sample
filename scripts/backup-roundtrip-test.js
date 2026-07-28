#!/usr/bin/env node
/**
 * Full backup -> disposable database/filesystem -> verification exercise.
 *
 * Nothing in the live database, uploads or logs is written. The destination
 * database/account names are random and validated before their exact cleanup.
 */

'use strict';

const fsp = require('node:fs/promises');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const { get: getConfigValue } = require('../src/config-source');
const backupFormat = require('./lib/backup-format');
const restore = require('./db-restore');
const { loadAdminCredentials } = require('./lib/admin-db');
const { execConfiguredNode } = require('./lib/configured-child');

const DB_PATTERN = /^cv_collector_rt_[0-9a-f]{12}$/;
const USER_PATTERN = /^cv_rt_[0-9a-f]{12}$/;

function quoteIdentifier(value) {
  if (!/^[A-Za-z0-9_]+$/.test(value)) throw new Error(`Unsafe identifier: ${value}`);
  return `\`${value}\``;
}

async function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close((err) => (err ? reject(err) : resolve(address.port)));
    });
  });
}

async function newestBackup() {
  const directory = path.join(config.projectRoot, 'backups');
  const names = await fsp.readdir(directory);
  const candidates = [];
  for (const name of names) {
    if (!name.toLowerCase().endsWith('.cvbak')) continue;
    const fullPath = path.join(directory, name);
    const stat = await fsp.stat(fullPath);
    if (stat.isFile()) candidates.push({ fullPath, mtimeMs: stat.mtimeMs });
  }
  if (candidates.length === 0) throw new Error('No .cvbak archive is available.');
  candidates.sort((left, right) => right.mtimeMs - left.mtimeMs);
  return candidates[0].fullPath;
}

function transformSchema(sql, database) {
  if (!DB_PATTERN.test(database)) throw new Error('Refusing an unvalidated test database name.');
  return sql.replace(/`cv_collector`/g, quoteIdentifier(database));
}

async function installSchema(connection, database) {
  for (const filename of ['01_schema.sql', '05_audit_log.sql']) {
    const source = await fsp.readFile(path.join(config.projectRoot, 'db', filename), 'utf8');
    await connection.query(transformSchema(source, database));
  }
}

async function createRestrictedUser(connection, database, user, password) {
  if (!DB_PATTERN.test(database) || !USER_PATTERN.test(user)) {
    throw new Error('Refusing unvalidated disposable account/database names.');
  }
  const account = `${connection.escape(user)}@${connection.escape('localhost')}`;
  await connection.query(`CREATE USER ${account} IDENTIFIED BY ${connection.escape(password)}`);
  const grants = [
    ['candidates', 'SELECT, INSERT, UPDATE'],
    ['resumes', 'SELECT, INSERT'],
    ['audit_log', 'SELECT, INSERT'],
    ['audit_chain_head', 'SELECT, UPDATE'],
    ['v_candidate_submissions', 'SELECT'],
  ];
  for (const [table, privileges] of grants) {
    await connection.query(
      `GRANT ${privileges} ON ${quoteIdentifier(database)}.${quoteIdentifier(table)} TO ${account}`
    );
  }
}

function childConfiguration({
  tempRoot,
  database,
  user,
  password,
  admin,
  port,
}) {
  return {
    app: {
      NODE_ENV: 'test',
      CV_TEST_PROJECT_ROOT: tempRoot,
      PORT: String(port),
      DB_HOST: config.db.host,
      DB_PORT: String(config.db.port),
      DB_NAME: database,
      DB_USER: user,
      DB_PASSWORD: password,
      DB_CONNECTION_LIMIT: '3',
      UPLOAD_DIR: 'uploads',
      ENCRYPTION_ENABLED: 'true',
      /* The disposable child needs the same data-encryption key to authenticate
       * restored ciphertext. It travels over the anonymous configuration pipe. */
      ENCRYPTION_KEY: getConfigValue('ENCRYPTION_KEY'),
      SMTP_HOST: '',
      SMTP_USER: '',
      SMTP_PASSWORD: '',
      AUTHORIZED_USERS: '',
    },
    admin: {
      DB_ADMIN_USER: admin.user,
      DB_ADMIN_PASSWORD: admin.password,
    },
  };
}

function equalValue(expected, actual) {
  if (Buffer.isBuffer(expected) || Buffer.isBuffer(actual)) {
    return Buffer.isBuffer(expected) && Buffer.isBuffer(actual) && expected.equals(actual);
  }
  if (expected === null || actual === null) return expected === actual;
  return String(expected) === String(actual);
}

async function compareRestoredRows(connection, parsedRows) {
  for (const [table, expectedRows] of Object.entries(parsedRows)) {
    const order = table === 'audit_log' ? 'seq' : 'id';
    const [actualRows] = await connection.query(
      `SELECT * FROM ${quoteIdentifier(table)} ORDER BY ${quoteIdentifier(order)}`
    );
    const columns = Object.keys(actualRows[0] || {});
    if (actualRows.length !== expectedRows.length) {
      throw new Error(`${table}: restored row count differs.`);
    }
    for (let rowIndex = 0; rowIndex < expectedRows.length; rowIndex += 1) {
      const expected = expectedRows[rowIndex];
      const actual = actualRows[rowIndex];
      if (columns.length !== expected.length) {
        throw new Error(`${table}: restored column count differs.`);
      }
      for (let columnIndex = 0; columnIndex < columns.length; columnIndex += 1) {
        if (!equalValue(expected[columnIndex], actual[columns[columnIndex]])) {
          throw new Error(
            `${table}: row ${rowIndex + 1}, column ${columns[columnIndex]} differs.`
          );
        }
      }
    }
  }
}

async function compareRestoredFiles(tempRoot, archive) {
  for (const entry of archive.entries) {
    let destination = null;
    if (entry.name.startsWith(backupFormat.UPLOADS_PREFIX)) {
      destination = path.join(
        tempRoot,
        'uploads',
        entry.name.slice(backupFormat.UPLOADS_PREFIX.length)
      );
    } else if (entry.name === backupFormat.HEAD_ENTRY) {
      destination = path.join(tempRoot, 'logs', 'audit-head.json');
    }
    if (!destination) continue;
    const restored = await fsp.readFile(destination);
    if (!restored.equals(entry.data)) {
      throw new Error(`${entry.name}: restored bytes differ from the archive.`);
    }
  }
}

async function cleanup(connection, database, user, tempRoot) {
  if (!DB_PATTERN.test(database) || !USER_PATTERN.test(user)) {
    throw new Error('Cleanup target validation failed; refusing destructive cleanup.');
  }
  const resolvedTemp = path.resolve(tempRoot);
  const resolvedOsTemp = path.resolve(os.tmpdir());
  if (
    path.dirname(resolvedTemp) !== resolvedOsTemp ||
    !path.basename(resolvedTemp).startsWith('cv-collector-roundtrip-')
  ) {
    throw new Error(`Temporary path validation failed; refusing to remove ${resolvedTemp}.`);
  }

  const account = `${connection.escape(user)}@${connection.escape('localhost')}`;
  await connection.query(`DROP DATABASE IF EXISTS ${quoteIdentifier(database)}`);
  await connection.query(`DROP USER IF EXISTS ${account}`);
  await fsp.rm(resolvedTemp, { recursive: true, force: true });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log(
      'Usage: node scripts/backup-roundtrip-test.js [--file path.cvbak]\n' +
        'Restores only into a random disposable DB/root, verifies, then removes both.'
    );
    return;
  }
  let archivePath = null;
  if (args.length === 0) archivePath = await newestBackup();
  else if (args.length === 2 && args[0] === '--file') archivePath = path.resolve(args[1]);
  else throw new Error('Expected no arguments, or exactly: --file path.cvbak');

  const archive = await restore.openArchive(archivePath, config.encryption.keys);
  const dump = archive.entries.find((entry) => entry.name === backupFormat.DUMP_ENTRY);
  if (!dump) throw new Error('Archive has no database dump.');
  const counts = archive.manifest.dump.row_counts;
  const parsedRows = restore.parseDump(dump.data, counts);
  restore.validateArchiveRows(
    archive,
    {
      rowCounts: counts,
      uploadCount: archive.manifest.uploads.count,
      uploadBytes: archive.manifest.uploads.bytes,
      auditHead: archive.manifest.audit_head,
    },
    parsedRows,
    config.encryption.keys
  );

  const suffix = crypto.randomBytes(6).toString('hex');
  const database = `cv_collector_rt_${suffix}`;
  const user = `cv_rt_${suffix}`;
  const password = `Aa1!${crypto.randomBytes(32).toString('base64url')}`;
  const tempRoot = await fsp.mkdtemp(path.join(os.tmpdir(), 'cv-collector-roundtrip-'));
  const port = await freePort();
  const admin = loadAdminCredentials({ purpose: 'Encrypted backup round-trip test' });
  const adminConnection = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    multipleStatements: true,
    dateStrings: true,
  });

  let disposableCreated = false;
  try {
    await installSchema(adminConnection, database);
    await createRestrictedUser(adminConnection, database, user, password);
    disposableCreated = true;

    const childConfig = childConfiguration({
      tempRoot,
      database,
      user,
      password,
      admin,
      port,
    });
    const restoreResult = await execConfiguredNode(
      [
        path.join(config.projectRoot, 'scripts', 'db-restore.js'),
        '--file',
        archivePath,
        '--apply',
      ],
      {
        projectRoot: config.projectRoot,
        cwd: config.projectRoot,
        app: childConfig.app,
        admin: childConfig.admin,
        windowsHide: true,
        timeout: 120_000,
        maxBuffer: 8 * 1024 * 1024,
      }
    );
    if (!/RESTORE VERIFIED/.test(restoreResult.stdout)) {
      throw new Error('Restore process exited without its verification marker.');
    }

    await adminConnection.query(`USE ${quoteIdentifier(database)}`);
    await compareRestoredRows(adminConnection, parsedRows);
    await compareRestoredFiles(tempRoot, archive);

    const auditResult = await execConfiguredNode(
      [path.join(config.projectRoot, 'scripts', 'audit-verify.js')],
      {
        projectRoot: config.projectRoot,
        cwd: config.projectRoot,
        app: childConfig.app,
        windowsHide: true,
        timeout: 60_000,
        maxBuffer: 4 * 1024 * 1024,
      }
    );
    if (!/CHAIN VERIFIED/.test(auditResult.stdout)) {
      throw new Error('Restored audit chain did not produce its verification marker.');
    }

    console.log(`PASS  archive opened and every encrypted row/file/head authenticated`);
    console.log(`PASS  restore applied to disposable database with prepared statements`);
    console.log(`PASS  restored rows and file bytes match the archive exactly`);
    console.log(`PASS  restored audit chain and signed external head verify`);
    console.log(`backup-roundtrip-test: VERIFIED ${path.basename(archivePath)}`);
  } finally {
    if (disposableCreated) {
      await adminConnection.query('USE information_schema').catch(() => {});
      await cleanup(adminConnection, database, user, tempRoot);
    } else {
      if (DB_PATTERN.test(database)) {
        await adminConnection
          .query(`DROP DATABASE IF EXISTS ${quoteIdentifier(database)}`)
          .catch(() => {});
      }
      if (USER_PATTERN.test(user)) {
        const account = `${adminConnection.escape(user)}@${adminConnection.escape('localhost')}`;
        await adminConnection.query(`DROP USER IF EXISTS ${account}`).catch(() => {});
      }
      const resolved = path.resolve(tempRoot);
      if (
        path.dirname(resolved) === path.resolve(os.tmpdir()) &&
        path.basename(resolved).startsWith('cv-collector-roundtrip-')
      ) {
        await fsp.rm(resolved, { recursive: true, force: true }).catch(() => {});
      }
    }
    await adminConnection.end().catch(() => {});
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`backup-roundtrip-test FAILED: ${err.message}`);
    process.exitCode = 1;
  });
}

module.exports = { main };
