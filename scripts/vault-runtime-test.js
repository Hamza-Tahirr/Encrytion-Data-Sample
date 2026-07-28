#!/usr/bin/env node

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { PROTOCOL } = require('../src/config-source');
const { spawnConfiguredNode } = require('./lib/configured-child');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const PRELOAD = path.join(PROJECT_ROOT, 'scripts', 'lib', 'vault-preload.js');
const OUTPUT_LIMIT = 64 * 1024;

function childEnvironment() {
  const clean = Object.create(null);
  for (const key of [
    'SystemRoot',
    'WINDIR',
    'COMSPEC',
    'PATHEXT',
    'PATH',
    'TEMP',
    'TMP',
  ]) {
    if (typeof process.env[key] === 'string') clean[key] = process.env[key];
  }
  clean.CV_CONFIG_PIPE_FD = '3';
  clean.DB_PASSWORD = 'ambient-value-must-be-scrubbed';
  clean.DB_ADMIN_PASSWORD = 'ambient-admin-value-must-be-scrubbed';
  return clean;
}

function capture(stream) {
  const chunks = [];
  let size = 0;
  stream.on('data', (chunk) => {
    size += chunk.length;
    if (size <= OUTPUT_LIMIT) chunks.push(Buffer.from(chunk));
  });
  return () => Buffer.concat(chunks).toString('utf8');
}

async function runPreloaded(source, payload) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8');
  const child = spawn(process.execPath, ['--require', PRELOAD, '-e', source], {
    cwd: PROJECT_ROOT,
    env: childEnvironment(),
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
  });
  const stdout = capture(child.stdout);
  const stderr = capture(child.stderr);
  child.stdio[3].end(encoded, () => encoded.fill(0));

  const result = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  return { ...result, stdout: stdout(), stderr: stderr() };
}

function appValues(secret) {
  return {
    NODE_ENV: 'development',
    PORT: '3000',
    DB_HOST: '127.0.0.1',
    DB_PORT: '3307',
    DB_USER: 'cv_app',
    DB_PASSWORD: secret,
    DB_NAME: 'runtime_probe_db',
    ENCRYPTION_KEY: '33'.repeat(32),
    ENCRYPTION_ENABLED: 'true',
  };
}

async function main() {
  const secret = `runtime-probe-${crypto.randomBytes(18).toString('hex')}`;

  const direct = await new Promise((resolve, reject) => {
    /* Matches on 'launcher', not on 'vault launcher'.
     *
     * src/config.js has TWO refusal messages for "no key was supplied", and which
     * one fires depends on how the key is configured:
     *
     *   * the vault wording, when ENCRYPTION_KEY is expected from a sealed vault;
     *   * the split-store wording (src/config.js:299-308) when the SHARE_A_ and
     *     SHARE_B_ settings are present - "this command was started WITHOUT the
     *     launcher that reconstructs it".
     *
     * Both are correct fail-closed behaviour and both name the launcher, but only
     * the first contains the exact phrase 'vault launcher'. Asserting on that phrase
     * made this test go red the moment the project moved its key into the two-store
     * split, reporting a security regression that had not happened - the far worse
     * outcome, because a security test that cries wolf gets ignored.
     *
     * 'launcher' is still specific enough to do the job: it distinguishes a
     * deliberate launcher-related refusal from an unrelated crash (a syntax error, a
     * missing module), which is the only thing exit 22 needs to catch. */
    const source =
      "try{require('./src/config');process.exit(21)}catch(e){" +
      "if(!String(e.message).includes('launcher'))process.exit(22)}";
    const child = spawn(process.execPath, ['-e', source], {
      cwd: PROJECT_ROOT,
      env: Object.create(null),
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdout = capture(child.stdout);
    const stderr = capture(child.stderr);
    child.once('error', reject);
    child.once('close', (code, signal) =>
      resolve({ code, signal, stdout: stdout(), stderr: stderr() })
    );
  });
  assert.equal(direct.code, 0, 'direct production config access must fail closed');

  const directTestMode = await new Promise((resolve, reject) => {
    /* Same widening as the probe above, and for the same reason. The property under
     * test here is unchanged and is the important one: NODE_ENV=test must not turn
     * the environment variables below into a usable fallback. */
    const source =
      "try{require('./src/config');process.exit(23)}catch(e){" +
      "if(!String(e.message).includes('launcher'))process.exit(24)}";
    const child = spawn(process.execPath, ['-e', source], {
      cwd: PROJECT_ROOT,
      env: {
        NODE_ENV: 'test',
        DB_USER: 'cv_app',
        DB_PASSWORD: 'must-not-load',
        DB_NAME: 'must_not_load',
        ENCRYPTION_KEY: '66'.repeat(32),
      },
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    child.once('error', reject);
    child.once('close', (code) => resolve(code));
  });
  assert.equal(directTestMode, 0, 'NODE_ENV=test must not enable an environment fallback');

  const appProbe =
    "const c=require('./src/config');" +
    "if(c.db.database!=='runtime_probe_db'||!c.db.password)process.exit(31);" +
    "if(process.env.DB_PASSWORD!==undefined)process.exit(32);" +
    "try{require('./scripts/lib/admin-db').loadAdminCredentials();process.exit(33)}catch{}";
  const appResult = await runPreloaded(appProbe, {
    protocol: PROTOCOL,
    app: appValues(secret),
  });
  assert.equal(appResult.code, 0, 'app-only private-pipe bootstrap must succeed');

  const adminProbe =
    "const c=require('./src/config');" +
    "const a=require('./scripts/lib/admin-db').loadAdminCredentials();" +
    "if(c.db.database!=='runtime_probe_db'||a.user!=='runtime_probe_admin')process.exit(41);" +
    "if(process.env.DB_PASSWORD!==undefined||process.env.DB_ADMIN_PASSWORD!==undefined)process.exit(42);";
  const adminResult = await runPreloaded(adminProbe, {
    protocol: PROTOCOL,
    app: appValues(secret),
    admin: {
      DB_ADMIN_USER: 'runtime_probe_admin',
      DB_ADMIN_PASSWORD: `${secret}-admin`,
    },
  });
  assert.equal(adminResult.code, 0, 'admin-scoped private-pipe bootstrap must succeed');

  const tempRoot = await fsp.mkdtemp(path.join(os.tmpdir(), 'cv-vault-node-path-test-'));
  try {
    await fsp.mkdir(path.join(tempRoot, 'scripts', 'lib'), { recursive: true });
    await fsp.mkdir(path.join(tempRoot, 'src'), { recursive: true });
    await fsp.copyFile(
      path.join(PROJECT_ROOT, 'scripts', 'lib', 'vault-preload.js'),
      path.join(tempRoot, 'scripts', 'lib', 'vault-preload.js')
    );
    await fsp.copyFile(
      path.join(PROJECT_ROOT, 'src', 'config-source.js'),
      path.join(tempRoot, 'src', 'config-source.js')
    );
    const probePath = path.join(tempRoot, 'scripts', 'dependency-probe.js');
    await fsp.writeFile(
      probePath,
      "'use strict';\n" +
        "require('mysql2/promise');\n" +
        "const source = require('../src/config-source');\n" +
        "if (source.get('DB_NAME') !== 'runtime_probe_db') process.exit(51);\n" +
        "if (process.env.NODE_PATH !== undefined) process.exit(52);\n"
    );

    const child = spawnConfiguredNode(['scripts/dependency-probe.js'], {
      projectRoot: tempRoot,
      cwd: tempRoot,
      app: appValues(secret),
      env: {
        ...childEnvironment(),
        NODE_PATH: path.join(PROJECT_ROOT, 'node_modules'),
      },
      stdio: ['ignore', 'ignore', 'ignore', 'pipe'],
    });
    const result = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code) => resolve(code));
    });
    assert.equal(
      result,
      0,
      'isolated child must resolve dependencies through the validated NODE_PATH'
    );
  } finally {
    await fsp.rm(tempRoot, { recursive: true, force: true });
  }

  const combinedOutput =
    direct.stdout +
    direct.stderr +
    appResult.stdout +
    appResult.stderr +
    adminResult.stdout +
    adminResult.stderr;
  assert.equal(combinedOutput.includes(secret), false, 'sentinel secret must never reach output');
  assert.equal(
    combinedOutput.includes('ambient-value-must-be-scrubbed'),
    false,
    'ambient secret must never reach output'
  );

  console.log('Vault runtime isolation tests passed (7 assertions).');
}

main().catch((error) => {
  console.error(`Vault runtime isolation test failed: ${error.message}`);
  process.exitCode = 1;
});
