/**
 * Run the existing end-to-end suite without pointing it at the real application
 * database or any real application files.
 *
 * This wrapper creates four disposable boundaries before it starts the server:
 *
 *   - a project copy under os.tmpdir() (with secrets/data directories excluded);
 *   - a cryptographically random MySQL database;
 *   - a cryptographically random, least-privilege MySQL application account;
 *   - fresh encryption/authentication material and a synthetic allowed address.
 *
 * The elevated account is loaded by the original CLI-only admin credential
 * loader. It is passed through a private pipe to the short-lived test runner
 * only; the web server child never receives DB_ADMIN_USER or DB_ADMIN_PASSWORD.
 *
 * The old cascade-delete fixture is omitted only in the disposable copy. It
 * deliberately deletes a row whose submission.created audit entry must remain,
 * so running it immediately before the audit reconciliation makes a healthy
 * detector look like a broken system. The final audit verification still runs,
 * and every production authentication/submission test remains unchanged.
 *
 * Cleanup uses only Node APIs. No shell command, wildcard, production database
 * name, production account name, or production data path is ever used.
 */

'use strict';

const fsp = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const net = require('node:net');
const mysql = require('mysql2/promise');
const cryptoModule = require('../src/crypto');
const { get: getConfigValue } = require('../src/config-source');
const { loadAdminCredentials } = require('./lib/admin-db');
const { spawnConfiguredNode } = require('./lib/configured-child');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const ORIGINAL_NODE_MODULES = path.join(PROJECT_ROOT, 'node_modules');
const TEMP_PREFIX = 'cv-collector-e2e-';
const CHILD_OUTPUT_LIMIT = 12 * 1024 * 1024;
const SERVER_START_TIMEOUT_MS = 30_000;
const TEST_TIMEOUT_MS = 5 * 60_000;
const CHILD_STOP_TIMEOUT_MS = 12_000;

const TOP_LEVEL_EXCLUSIONS = new Set([
  '.git',
  'node_modules',
  '.env',
  '.env.admin',
  '.env.vault',
  '.env.admin.vault',
  /* The two MySQL container root passwords, for the servers that hold the two
   * halves of the master key.
   *
   * This name has to be listed HERE and cannot be left to TOP_LEVEL_SECRET_PATTERN
   * below, because that pattern's `\.env(?:$|\.)` branch is anchored with `$` and
   * therefore matches the exact name ".env" only - ".env.docker" sails straight
   * past it, exactly as ".env.admin" and ".env.vault" would if they were not named
   * here. Without this line a crashed or Ctrl-C'd run leaves both root passwords in
   * %TEMP% under default temporary-directory permissions. */
  '.env.docker',
  '.vault-migration-pending',
  'backups',
  'decrypted',
  'logs',
  'uploads',
  'docs',
]);
const TOP_LEVEL_SECRET_PATTERN =
  /^(?:\.env(?:$|\.)|.*\.(?:pem|key|p12|pfx|oldkey|encrypting|rotating))$/i;

function nonBlank(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function originalDatabaseSettings() {
  const configuredHost = getConfigValue('DB_HOST');
  const configuredPort = getConfigValue('DB_PORT');
  const host = nonBlank(configuredHost) ? configuredHost.trim() : '127.0.0.1';
  const rawPort = nonBlank(configuredPort) ? configuredPort.trim() : '3307';
  const port = Number(rawPort);

  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`DB_PORT must be a valid TCP port; got ${JSON.stringify(rawPort)}.`);
  }

  /* The disposable account is deliberately restricted to @localhost. Refusing a
   * remote server keeps this safety harness from unexpectedly provisioning an
   * account on shared infrastructure. */
  if (!['127.0.0.1', 'localhost', '::1'].includes(host.toLowerCase())) {
    throw new Error(
      `The isolated E2E runner only operates on a loopback MySQL host; got ${JSON.stringify(host)}.`
    );
  }

  return { host, port };
}

function assertDisposableDatabaseName(value) {
  if (!/^cv_e2e_[a-f0-9]{20}$/.test(value) || Buffer.byteLength(value, 'utf8') > 64) {
    throw new Error('Refusing database operation: the generated disposable name failed validation.');
  }
  return value;
}

function assertDisposableUserName(value) {
  if (!/^cv_e2e_[a-f0-9]{16}$/.test(value) || Buffer.byteLength(value, 'utf8') > 32) {
    throw new Error('Refusing account operation: the generated disposable name failed validation.');
  }
  return value;
}

function disposableAccountSql(userName) {
  assertDisposableUserName(userName);
  return `'${userName}'@'localhost'`;
}

function disposableDatabaseSql(databaseName) {
  assertDisposableDatabaseName(databaseName);
  return `\`${databaseName}\``;
}

function assertDisposableTempRoot(tempRoot) {
  const tempBase = path.resolve(os.tmpdir());
  const resolved = path.resolve(tempRoot);
  const relative = path.relative(tempBase, resolved);

  if (
    relative === '' ||
    relative.startsWith(`..${path.sep}`) ||
    relative === '..' ||
    path.isAbsolute(relative) ||
    relative.includes(path.sep) ||
    !relative.startsWith(TEMP_PREFIX)
  ) {
    throw new Error('Refusing recursive cleanup: the path is not our direct mkdtemp child.');
  }
  return resolved;
}

async function removeDisposableTempRoot(tempRoot) {
  const resolved = assertDisposableTempRoot(tempRoot);
  let stat;
  try {
    stat = await fsp.lstat(resolved);
  } catch (err) {
    if (err.code === 'ENOENT') return;
    throw err;
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new Error('Refusing recursive cleanup: the disposable root is not a real directory.');
  }
  await fsp.rm(resolved, {
    recursive: true,
    force: true,
    maxRetries: 3,
    retryDelay: 100,
  });
}

async function copyTree(source, destination) {
  const stat = await fsp.lstat(source);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to follow a symlink while copying: ${source}`);
  }

  if (stat.isDirectory()) {
    await fsp.mkdir(destination, { recursive: true });
    const entries = await fsp.readdir(source, { withFileTypes: true });
    for (const entry of entries) {
      await copyTree(path.join(source, entry.name), path.join(destination, entry.name));
    }
    return;
  }

  if (!stat.isFile()) {
    throw new Error(`Unsupported filesystem entry in project copy: ${source}`);
  }
  await fsp.copyFile(source, destination);
}

async function copyProject(tempRoot) {
  await fsp.mkdir(tempRoot, { recursive: true });
  const entries = await fsp.readdir(PROJECT_ROOT, { withFileTypes: true });
  for (const entry of entries) {
    if (
      TOP_LEVEL_EXCLUSIONS.has(entry.name) ||
      TOP_LEVEL_SECRET_PATTERN.test(entry.name)
    ) {
      continue;
    }
    await copyTree(path.join(PROJECT_ROOT, entry.name), path.join(tempRoot, entry.name));
  }

  /* These assertions happen before fresh, empty logs/uploads directories are
   * created. They ensure a future edit cannot silently weaken the exclusion set. */
  for (const name of TOP_LEVEL_EXCLUSIONS) {
    try {
      await fsp.lstat(path.join(tempRoot, name));
      throw new Error(`Project copy unexpectedly contains excluded entry ${name}.`);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
  }
  const copiedNames = await fsp.readdir(tempRoot);
  const copiedSecret = copiedNames.find((name) => TOP_LEVEL_SECRET_PATTERN.test(name));
  if (copiedSecret) {
    throw new Error(`Project copy unexpectedly contains secret-like entry ${copiedSecret}.`);
  }
}

function rewriteSchemaDatabase(source, databaseName, sourceLabel) {
  assertDisposableDatabaseName(databaseName);
  const exactIdentifier = /`cv_collector`/g;
  const matches = source.match(exactIdentifier) || [];
  if (matches.length === 0) {
    throw new Error(`${sourceLabel} no longer contains the expected \`cv_collector\` identifier.`);
  }

  const rewritten = source.replace(exactIdentifier, `\`${databaseName}\``);
  if (rewritten.includes('`cv_collector`')) {
    throw new Error(`${sourceLabel} still contains the production database identifier.`);
  }
  return rewritten;
}

async function rewriteDisposableSchemas(tempRoot, databaseName) {
  for (const name of ['01_schema.sql', '05_audit_log.sql']) {
    const filePath = path.join(tempRoot, 'db', name);
    const source = await fsp.readFile(filePath, 'utf8');
    const rewritten = rewriteSchemaDatabase(source, databaseName, `db/${name}`);
    await fsp.writeFile(filePath, rewritten, 'utf8');
  }
}

async function omitLegacyDestructiveCascadeFixture(tempRoot) {
  const filePath = path.join(tempRoot, 'scripts', 'e2e-test.js');
  const source = await fsp.readFile(filePath, 'utf8');
  const startMarker =
    "  await test('Deleting a candidate row cascades to their resume rows', async () => {";
  const endMarker =
    "  await test('No orphan resume rows exist anywhere in the database', async () => {";
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start + startMarker.length);

  if (
    start < 0 ||
    end < 0 ||
    source.indexOf(startMarker, start + startMarker.length) !== -1 ||
    source.indexOf(endMarker, end + endMarker.length) !== -1
  ) {
    throw new Error(
      'Could not identify exactly one legacy cascade fixture in the disposable E2E copy.'
    );
  }

  const removed = source.slice(start, end);
  if (
    !removed.includes("await db.execute('DELETE FROM candidates WHERE id = ?', [targetId])") ||
    !removed.includes('ON DELETE CASCADE')
  ) {
    throw new Error(
      'Refusing to omit the cascade fixture because its expected destructive statements changed.'
    );
  }

  const explanation =
    "  console.log(`${DIM}SKIP  The legacy destructive cascade fixture is omitted in the " +
    "isolated audit run; the final keyed submission reconciliation still runs.${RESET}`);\n\n";
  await fsp.writeFile(
    filePath,
    `${source.slice(0, start)}${explanation}${source.slice(end)}`,
    'utf8'
  );
}

function outputCollector(limit = CHILD_OUTPUT_LIMIT) {
  let chunks = [];
  let bytes = 0;
  let truncated = false;

  return {
    append(chunk) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      if (bytes >= limit) {
        truncated = true;
        return;
      }
      const remaining = limit - bytes;
      const kept = buffer.length <= remaining ? buffer : buffer.subarray(0, remaining);
      chunks.push(kept);
      bytes += kept.length;
      if (kept.length !== buffer.length) truncated = true;
    },
    text() {
      const body = Buffer.concat(chunks).toString('utf8');
      return truncated ? `${body}\n[output truncated by isolated runner]\n` : body;
    },
  };
}

function spawnCaptured(args, options) {
  const child = spawnConfiguredNode(args, {
    projectRoot: options.cwd,
    cwd: options.cwd,
    env: options.env,
    app: options.app,
    admin: options.admin,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
  });
  const stdout = outputCollector();
  const stderr = outputCollector();
  child.stdout.on('data', (chunk) => stdout.append(chunk));
  child.stderr.on('data', (chunk) => stderr.append(chunk));

  const record = {
    child,
    stdout,
    stderr,
    result: null,
    exit: null,
  };
  record.exit = new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      record.result = result;
      resolve(result);
    };
    child.once('error', (error) => finish({ code: null, signal: null, error }));
    child.once('exit', (code, signal) => finish({ code, signal, error: null }));
  });
  return record;
}

async function delay(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitWithTimeout(promise, timeoutMs) {
  let timer = null;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs);
  });
  const result = await Promise.race([promise, timeout]);
  if (timer) clearTimeout(timer);
  return result;
}

async function stopChild(record) {
  if (!record) return null;
  if (record.result) return record.result;

  record.child.kill('SIGTERM');
  let result = await waitWithTimeout(record.exit, CHILD_STOP_TIMEOUT_MS);
  if (result) return result;

  record.child.kill('SIGKILL');
  result = await waitWithTimeout(record.exit, 5_000);
  if (!result) {
    throw new Error('A child process did not stop after SIGTERM and SIGKILL.');
  }
  return result;
}

async function fetchHealth(port) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1_500);
  try {
    const response = await fetch(`http://localhost:${port}/api/health`, {
      signal: controller.signal,
    });
    if (!response.ok) return false;
    const body = await response.json();
    return body && body.ok === true && body.database === 'connected';
  } finally {
    clearTimeout(timer);
  }
}

async function waitForHealthyServer(serverRecord, port) {
  const deadline = Date.now() + SERVER_START_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (serverRecord.result) {
      const detail = serverRecord.result.error
        ? serverRecord.result.error.message
        : `exit ${serverRecord.result.code}, signal ${serverRecord.result.signal || 'none'}`;
      throw new Error(`Disposable server stopped before becoming healthy (${detail}).`);
    }
    try {
      if (await fetchHealth(port)) return;
    } catch {
      /* The port is not listening yet. Keep polling until the bounded deadline. */
    }
    await delay(150);
  }
  throw new Error(`Disposable server did not become healthy within ${SERVER_START_TIMEOUT_MS}ms.`);
}

function auditFailureCount(serverRecord) {
  const output = `${serverRecord.stdout.text()}\n${serverRecord.stderr.text()}`;
  return output.match(/\[audit\] FAILED to record\b/g)?.length || 0;
}

async function runAuditConcurrencyProbe({ serverRecord, port, adminConnection }) {
  const REQUESTS = 48;
  const [[before]] = await adminConnection.query(
    "SELECT COUNT(*) AS n FROM `audit_log` WHERE `event_type` = 'security.admin_probe'"
  );
  const failuresBefore = auditFailureCount(serverRecord);
  const started = process.hrtime.bigint();

  const responses = await Promise.all(
    Array.from({ length: REQUESTS }, async (_, index) => {
      const response = await fetch(
        `http://localhost:${port}/admin?isolated-audit-concurrency=${index}`,
        {
          redirect: 'manual',
        }
      );
      await response.arrayBuffer();
      return response.status;
    })
  );
  const responsesFinished = process.hrtime.bigint();
  const wrongStatus = responses.find((status) => status !== 404);
  if (wrongStatus !== undefined) {
    throw new Error(
      `The audit concurrency probe expected 404 responses, got ${wrongStatus}.`
    );
  }

  const deadline = Date.now() + 10_000;
  let durable = 0;
  let failures = 0;
  while (Date.now() < deadline) {
    const [[after]] = await adminConnection.query(
      "SELECT COUNT(*) AS n FROM `audit_log` WHERE `event_type` = 'security.admin_probe'"
    );
    durable = Number(after.n) - Number(before.n);
    failures = auditFailureCount(serverRecord) - failuresBefore;
    if (durable + failures >= REQUESTS) break;
    await delay(100);
  }

  const finished = process.hrtime.bigint();
  const responseMs = Number(responsesFinished - started) / 1e6;
  const settledMs = Number(finished - started) / 1e6;
  console.log(
    `[isolated-e2e] Audit concurrency probe: ${durable}/${REQUESTS} durable, ` +
      `${failures} alarm${failures === 1 ? '' : 's'}; HTTP ${responseMs.toFixed(1)}ms, ` +
      `settled ${settledMs.toFixed(1)}ms.`
  );

  return { requests: REQUESTS, durable, failures, responseMs, settledMs };
}

async function freeLoopbackPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const port = address && typeof address === 'object' ? address.port : null;
  await new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error('Could not reserve a disposable loopback port.');
  }
  return port;
}

function redact(text, secrets) {
  let result = String(text || '');
  const exactSecrets = [...new Set(secrets.filter(nonBlank))].sort(
    (left, right) => right.length - left.length
  );
  for (const secret of exactSecrets) {
    result = result.split(secret).join('<redacted>');
  }
  result = result
    .replace(/\b(DB_(?:ADMIN_)?PASSWORD|ENCRYPTION_KEY)\s*=\s*[^\s]+/gi, '$1=<redacted>')
    .replace(/\b(?:code|otp)\s*[:=]\s*\d{6}\b/gi, (match) =>
      match.replace(/\d{6}/, '<redacted-code>')
    )
    .replace(/\b\d{6}\b/g, '<redacted-code>');
  return result;
}

function baseChildConfiguration({
  database,
  appUser,
  appPassword,
  dbHost,
  dbPort,
  port,
  masterKey,
  allowedEmail,
  allowedHash,
}) {
  return {
    NODE_ENV: 'test',
    PORT: String(port),
    DB_HOST: dbHost,
    DB_PORT: String(dbPort),
    DB_USER: appUser,
    DB_PASSWORD: appPassword,
    DB_NAME: database,
    DB_CONNECTION_LIMIT: '8',
    UPLOAD_DIR: 'uploads',
    MAX_UPLOAD_MB: '5',
    ENCRYPTION_ENABLED: 'true',
    ENCRYPTION_KEY: masterKey,
    AUTHORIZED_USERS: allowedHash,
    TEST_ALLOWED_EMAIL: allowedEmail,
    SESSION_TTL_HOURS: '1',
    SESSION_EPOCH: '1',
    SMTP_HOST: '',
    SMTP_USER: '',
    SMTP_PASSWORD: '',
    SMTP_FROM: '',
    OTP_TTL_MINUTES: '10',
    OTP_MAX_ATTEMPTS: '5',
    OTP_RESEND_COOLDOWN_SECONDS: '1',
    OTP_MAX_REQUESTS_PER_WINDOW: '500',
    OTP_REQUEST_WINDOW_MINUTES: '1',
    RATE_LIMIT_MAX: '500',
    RATE_LIMIT_WINDOW_MINUTES: '1',
  };
}

async function preflightDisposableNames(connection, databaseName, userName) {
  assertDisposableDatabaseName(databaseName);
  assertDisposableUserName(userName);

  const [databases] = await connection.execute(
    'SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?',
    [databaseName]
  );
  if (databases.length !== 0) {
    throw new Error('The generated disposable database name unexpectedly already exists.');
  }

  const [users] = await connection.execute(
    'SELECT User FROM mysql.user WHERE User = ? AND Host = ?',
    [userName, 'localhost']
  );
  if (users.length !== 0) {
    throw new Error('The generated disposable application account unexpectedly already exists.');
  }
}

async function installSchemas(connection, tempRoot, databaseName) {
  assertDisposableDatabaseName(databaseName);
  for (const name of ['01_schema.sql', '05_audit_log.sql']) {
    const sql = await fsp.readFile(path.join(tempRoot, 'db', name), 'utf8');
    if (sql.includes('`cv_collector`')) {
      throw new Error(`Refusing schema install: db/${name} still names cv_collector.`);
    }
    await connection.query(sql);
  }
}

async function createRestrictedApplicationUser(
  connection,
  databaseName,
  userName,
  password
) {
  const database = disposableDatabaseSql(databaseName);
  const account = disposableAccountSql(userName);
  await connection.query(`CREATE USER ${account} IDENTIFIED BY ?`, [password]);

  const grants = [
    `GRANT SELECT, INSERT, UPDATE ON ${database}.\`candidates\` TO ${account}`,
    `GRANT SELECT, INSERT ON ${database}.\`resumes\` TO ${account}`,
    `GRANT SELECT, INSERT ON ${database}.\`audit_log\` TO ${account}`,
    `GRANT SELECT, UPDATE ON ${database}.\`audit_chain_head\` TO ${account}`,
    `GRANT SELECT ON ${database}.\`v_candidate_submissions\` TO ${account}`,
  ];
  for (const statement of grants) {
    await connection.query(statement);
  }
}

async function verifyRestrictedApplicationUser({
  host,
  port,
  database,
  user,
  password,
}) {
  const connection = await mysql.createConnection({ host, port, database, user, password });
  try {
    const [rows] = await connection.query('SHOW GRANTS');
    const lines = rows.map((row) => String(Object.values(row)[0] || ''));
    const expected = new Map([
      ['*.*', new Set(['USAGE'])],
      [`${database}.candidates`, new Set(['SELECT', 'INSERT', 'UPDATE'])],
      [`${database}.resumes`, new Set(['SELECT', 'INSERT'])],
      [`${database}.audit_log`, new Set(['SELECT', 'INSERT'])],
      [`${database}.audit_chain_head`, new Set(['SELECT', 'UPDATE'])],
      [`${database}.v_candidate_submissions`, new Set(['SELECT'])],
    ]);
    const actual = new Map();

    for (const line of lines) {
      const match = /^GRANT (.+?) ON (\S+) TO /i.exec(line);
      if (!match || /\bWITH\s+GRANT\s+OPTION\b/i.test(line)) {
        throw new Error('The disposable account received an unrecognised or delegable grant.');
      }
      const scope = match[2].replace(/`/g, '');
      if (!expected.has(scope) || actual.has(scope)) {
        throw new Error(`The disposable account received an unexpected grant scope: ${scope}.`);
      }
      const privileges = new Set(
        match[1]
          .split(',')
          .map((entry) => entry.trim().toUpperCase())
      );
      actual.set(scope, privileges);
    }

    for (const [scope, required] of expected) {
      const present = actual.get(scope);
      if (
        !present ||
        present.size !== required.size ||
        [...required].some((privilege) => !present.has(privilege))
      ) {
        throw new Error(`The disposable account does not have the exact grant set on ${scope}.`);
      }
    }
  } finally {
    await connection.end();
  }
}

async function cleanupDatabaseResources({
  connection,
  adminOptions,
  databaseName,
  userName,
  mayDropDatabase,
  mayDropUser,
}) {
  const errors = [];
  let cleanupConnection = connection;
  let ownsCleanupConnection = false;

  if (mayDropDatabase || mayDropUser) {
    try {
      if (!cleanupConnection) throw new Error('no existing admin connection');
      await cleanupConnection.ping();
    } catch {
      try {
        cleanupConnection = await mysql.createConnection({
          ...adminOptions,
          multipleStatements: false,
        });
        ownsCleanupConnection = true;
      } catch (err) {
        errors.push(new Error(`Could not reconnect for disposable database cleanup: ${err.message}`));
        cleanupConnection = null;
      }
    }
  }

  if (cleanupConnection && mayDropDatabase) {
    try {
      await cleanupConnection.query(
        `DROP DATABASE IF EXISTS ${disposableDatabaseSql(databaseName)}`
      );
    } catch (err) {
      errors.push(new Error(`Could not drop the disposable database: ${err.message}`));
    }
  }
  if (cleanupConnection && mayDropUser) {
    try {
      await cleanupConnection.query(
        `DROP USER IF EXISTS ${disposableAccountSql(userName)}`
      );
    } catch (err) {
      errors.push(new Error(`Could not drop the disposable application account: ${err.message}`));
    }
  }

  if (ownsCleanupConnection && cleanupConnection) {
    await cleanupConnection.end().catch((err) => {
      errors.push(new Error(`Could not close the cleanup connection: ${err.message}`));
    });
  }
  return errors;
}

async function main() {
  const databaseName = assertDisposableDatabaseName(
    `cv_e2e_${crypto.randomBytes(10).toString('hex')}`
  );
  const appUser = assertDisposableUserName(
    `cv_e2e_${crypto.randomBytes(8).toString('hex')}`
  );
  const appPassword = crypto.randomBytes(32).toString('base64url');
  const masterKey = crypto.randomBytes(32).toString('hex');
  const allowedEmail = `isolated.${crypto.randomBytes(8).toString('hex')}@example.com`;
  const keys = cryptoModule.createKeyRing(masterKey);
  const allowedHash = cryptoModule.allowlistHash(keys, allowedEmail);
  const dbSettings = originalDatabaseSettings();
  const admin = loadAdminCredentials({ purpose: 'The isolated end-to-end runner' });
  const adminOptions = {
    host: dbSettings.host,
    port: dbSettings.port,
    user: admin.user,
    password: admin.password,
  };
  const secrets = [admin.user, admin.password, appPassword, masterKey, allowedEmail];

  let tempRoot = null;
  let adminConnection = null;
  let serverRecord = null;
  let testRecord = null;
  let concurrencyProbe = null;
  let mayDropDatabase = false;
  let mayDropUser = false;
  let primaryError = null;
  const cleanupErrors = [];

  try {
    tempRoot = assertDisposableTempRoot(
      await fsp.mkdtemp(path.join(os.tmpdir(), TEMP_PREFIX))
    );
    console.log('[isolated-e2e] Creating a secret-free disposable project copy...');
    await copyProject(tempRoot);
    await rewriteDisposableSchemas(tempRoot, databaseName);
    await omitLegacyDestructiveCascadeFixture(tempRoot);
    await fsp.mkdir(path.join(tempRoot, 'uploads'), { recursive: true });
    await fsp.mkdir(path.join(tempRoot, 'logs'), { recursive: true });

    adminConnection = await mysql.createConnection({
      ...adminOptions,
      multipleStatements: true,
    });
    await preflightDisposableNames(adminConnection, databaseName, appUser);

    /* Once absence is proven, cleanup is authorised for these two random names.
     * The flags are set before DDL because a multi-statement schema can create the
     * database and then fail later; that partial database must still be removed. */
    mayDropDatabase = true;
    console.log('[isolated-e2e] Installing schemas in a disposable database...');
    await installSchemas(adminConnection, tempRoot, databaseName);

    mayDropUser = true;
    await createRestrictedApplicationUser(
      adminConnection,
      databaseName,
      appUser,
      appPassword
    );
    await verifyRestrictedApplicationUser({
      host: dbSettings.host,
      port: dbSettings.port,
      database: databaseName,
      user: appUser,
      password: appPassword,
    });

    const port = await freeLoopbackPort();
    const serverConfig = baseChildConfiguration({
      database: databaseName,
      appUser,
      appPassword,
      dbHost: dbSettings.host,
      dbPort: dbSettings.port,
      port,
      masterKey,
      allowedEmail,
      allowedHash,
    });
    const testAdmin = {
      DB_ADMIN_USER: admin.user,
      DB_ADMIN_PASSWORD: admin.password,
    };
    const childEnv = {
      ...process.env,
      NODE_PATH: ORIGINAL_NODE_MODULES,
    };

    console.log('[isolated-e2e] Starting the disposable least-privilege server...');
    serverRecord = spawnCaptured(['src/server.js'], {
      cwd: tempRoot,
      env: childEnv,
      app: serverConfig,
    });
    await waitForHealthyServer(serverRecord, port);

    /* This burst is intentionally before the original suite. The /admin route
     * returns immediately while its best-effort audit append continues, which is
     * the exact interleaving that can expose a DB-head/external-head race. Every
     * request must produce one durable entry; a clean chain with missing events is
     * not success. */
    concurrencyProbe = await runAuditConcurrencyProbe({
      serverRecord,
      port,
      adminConnection,
    });

    console.log('[isolated-e2e] Server is healthy; running the existing E2E suite...\n');
    testRecord = spawnCaptured(['scripts/e2e-test.js'], {
      cwd: tempRoot,
      env: childEnv,
      app: serverConfig,
      admin: testAdmin,
    });
    let testResult = await waitWithTimeout(testRecord.exit, TEST_TIMEOUT_MS);
    if (!testResult) {
      await stopChild(testRecord);
      throw new Error(`The E2E suite exceeded its ${TEST_TIMEOUT_MS}ms safety timeout.`);
    }

    /* Print the original suite's output (including its RESULT summary), but only
     * after exact secrets and any six-digit login codes have been redacted. */
    process.stdout.write(redact(testRecord.stdout.text(), secrets));
    process.stderr.write(redact(testRecord.stderr.text(), secrets));

    if (testResult.error) {
      throw new Error(`Could not spawn the E2E suite: ${testResult.error.message}`);
    }
    if (testResult.code !== 0) {
      throw new Error(
        `The isolated E2E suite exited with code ${testResult.code}` +
          (testResult.signal ? ` (${testResult.signal})` : '') +
          '.'
      );
    }

    /* A best-effort audit call can fail after its HTTP response has already made
     * the request-level test pass. Treat the server's explicit durability alarm
     * as a suite failure so the wrapper cannot hide a real audit outage. */
    await delay(500);
    const serverOutput = `${serverRecord.stdout.text()}\n${serverRecord.stderr.text()}`;
    const auditRecordingFailures =
      serverOutput.match(/\[audit\] FAILED to record\b/g)?.length || 0;
    if (
      concurrencyProbe &&
      (concurrencyProbe.durable !== concurrencyProbe.requests || concurrencyProbe.failures > 0)
    ) {
      throw new Error(
        `The audit concurrency probe preserved ${concurrencyProbe.durable}/` +
          `${concurrencyProbe.requests} events and emitted ${concurrencyProbe.failures} ` +
          `durability alarm${concurrencyProbe.failures === 1 ? '' : 's'}.`
      );
    }
    if (auditRecordingFailures > 0) {
      throw new Error(
        `The disposable server reported ${auditRecordingFailures} audit-recording ` +
          `failure${auditRecordingFailures === 1 ? '' : 's'} during otherwise passing requests.`
      );
    }
  } catch (err) {
    primaryError = err;
  } finally {
    if (testRecord && !testRecord.result) {
      await stopChild(testRecord).catch((err) => cleanupErrors.push(err));
    }
    if (serverRecord) {
      await stopChild(serverRecord).catch((err) => cleanupErrors.push(err));
    }

    const dbCleanupErrors = await cleanupDatabaseResources({
      connection: adminConnection,
      adminOptions,
      databaseName,
      userName: appUser,
      mayDropDatabase,
      mayDropUser,
    });
    cleanupErrors.push(...dbCleanupErrors);

    if (adminConnection) {
      await adminConnection.end().catch((err) => {
        cleanupErrors.push(new Error(`Could not close the setup connection: ${err.message}`));
      });
    }
    if (tempRoot) {
      await removeDisposableTempRoot(tempRoot).catch((err) => cleanupErrors.push(err));
    }
  }

  if (primaryError) {
    if (serverRecord) {
      const diagnostics = redact(
        `${serverRecord.stdout.text()}\n${serverRecord.stderr.text()}`,
        secrets
      )
        .trim()
        .split(/\r?\n/)
        .slice(-80)
        .join('\n');
      if (diagnostics) {
        console.error('\n[isolated-e2e] Sanitized disposable-server diagnostics:');
        console.error(diagnostics);
      }
    }
    if (cleanupErrors.length > 0) {
      primaryError.message +=
        ` Cleanup also reported: ` + cleanupErrors.map((err) => err.message).join(' | ');
    }
    throw primaryError;
  }
  if (cleanupErrors.length > 0) {
    throw new AggregateError(cleanupErrors, 'The E2E run passed, but disposable cleanup failed.');
  }

  console.log(
    '\n[isolated-e2e] PASS: suite completed and its temporary database, account, and files were removed.'
  );
}

main().catch((err) => {
  /* `redact` is also applied inside the main flow before any captured child output
   * is shown. This last line intentionally reports only the wrapper's concise
   * error; mysql2 does not include passwords in normal error messages. */
  console.error(`\n[isolated-e2e] FAILED: ${err.message}`);
  process.exitCode = 1;
});
