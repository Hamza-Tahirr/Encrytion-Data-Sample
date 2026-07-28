/**
 * Spawn a Node child with an authenticated in-memory configuration session.
 *
 * This is for test/recovery orchestration that must start another project
 * script after the top-level vault launcher has already unlocked. Decrypted
 * values travel only over inherited anonymous descriptor 3, never argv or the
 * child environment.
 */

'use strict';

const path = require('node:path');
const { spawn } = require('node:child_process');
const {
  APP_KEY_ALLOWLIST,
  ADMIN_KEY_ALLOWLIST,
} = require('./vault-envelope');
const { PROTOCOL, MAX_PIPE_BYTES } = require('../../src/config-source');

const PIPE_FD = 3;
const PIPE_ENV_NAME = 'CV_CONFIG_PIPE_FD';
const DEFAULT_OUTPUT_LIMIT = 8 * 1024 * 1024;

function deleteKeyCaseInsensitive(environment, key) {
  const wanted = key.toUpperCase();
  for (const candidate of Object.keys(environment)) {
    if (candidate.toUpperCase() === wanted) delete environment[candidate];
  }
}

function childEnvironment(source = process.env) {
  const environment = { ...source };
  for (const key of [...APP_KEY_ALLOWLIST, ...ADMIN_KEY_ALLOWLIST]) {
    deleteKeyCaseInsensitive(environment, key);
  }
  for (const key of [
    PIPE_ENV_NAME,
    'CV_ALLOW_SYNTHETIC_CONFIG',
    'NODE_OPTIONS',
    'NODE_DEBUG',
    'MYSQL_PWD',
    'DOTENV_CONFIG_PATH',
    'DOTENV_CONFIG_ENCODING',
    'DOTENV_CONFIG_DEBUG',
    'DOTENV_CONFIG_OVERRIDE',
  ]) {
    deleteKeyCaseInsensitive(environment, key);
  }
  environment[PIPE_ENV_NAME] = String(PIPE_FD);
  return environment;
}

function encodePayload(app, admin) {
  if (!app || typeof app !== 'object' || Array.isArray(app)) {
    throw new TypeError('Configured child requires an application settings object.');
  }
  const message =
    admin === undefined || admin === null
      ? { protocol: PROTOCOL, app }
      : { protocol: PROTOCOL, app, admin };
  const bytes = Buffer.from(JSON.stringify(message), 'utf8');
  if (bytes.length < 1 || bytes.length > MAX_PIPE_BYTES) {
    bytes.fill(0);
    throw new Error('Configured-child payload exceeds its safety limit.');
  }
  return bytes;
}

function spawnConfiguredNode(arguments_, options) {
  if (!Array.isArray(arguments_) || arguments_.length === 0) {
    throw new TypeError('Configured child needs a project script argument.');
  }
  const {
    projectRoot,
    cwd = projectRoot,
    app,
    admin = null,
    env = process.env,
    windowsHide = true,
    stdio = ['ignore', 'pipe', 'pipe', 'pipe'],
  } = options || {};
  if (!path.isAbsolute(projectRoot)) {
    throw new TypeError('Configured child projectRoot must be absolute.');
  }
  if (!Array.isArray(stdio) || stdio.length < 4 || stdio[PIPE_FD] !== 'pipe') {
    throw new TypeError('Configured child requires a private pipe at stdio index 3.');
  }

  const preload = path.join(projectRoot, 'scripts', 'lib', 'vault-preload.js');
  const payload = encodePayload(app, admin);
  let child;
  try {
    child = spawn(
      process.execPath,
      ['--require', preload, ...arguments_],
      {
        cwd,
        env: childEnvironment(env),
        shell: false,
        windowsHide,
        stdio,
      }
    );
  } catch (error) {
    payload.fill(0);
    throw error;
  }

  child.stdio[PIPE_FD].once('error', () => payload.fill(0));
  child.stdio[PIPE_FD].end(payload, () => payload.fill(0));
  child.once('error', () => payload.fill(0));
  child.once('close', () => payload.fill(0));
  return child;
}

function captureBounded(stream, limit, label, child) {
  const chunks = [];
  let total = 0;
  let exceeded = false;
  stream.on('data', (chunk) => {
    total += chunk.length;
    if (total <= limit) {
      chunks.push(Buffer.from(chunk));
      return;
    }
    exceeded = true;
    child.kill();
  });
  return () => {
    if (exceeded) throw new Error(`${label} exceeded its ${limit}-byte output limit.`);
    return Buffer.concat(chunks).toString('utf8');
  };
}

async function execConfiguredNode(arguments_, options) {
  const {
    timeout = 120_000,
    maxBuffer = DEFAULT_OUTPUT_LIMIT,
  } = options || {};
  const child = spawnConfiguredNode(arguments_, options);
  const stdout = captureBounded(child.stdout, maxBuffer, 'Configured child stdout', child);
  const stderr = captureBounded(child.stderr, maxBuffer, 'Configured child stderr', child);
  let timer;
  const result = await new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Configured child exceeded its ${timeout}ms timeout.`));
    }, timeout);
    timer.unref?.();
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal }));
  }).finally(() => clearTimeout(timer));

  const output = { ...result, stdout: stdout(), stderr: stderr() };
  if (output.code !== 0) {
    const error = new Error(
      `Configured child exited with code ${output.code}` +
        (output.signal ? ` (${output.signal})` : '') +
        '.'
    );
    error.code = output.code;
    error.signal = output.signal;
    error.stdout = output.stdout;
    error.stderr = output.stderr;
    throw error;
  }
  return output;
}

module.exports = Object.freeze({
  childEnvironment,
  spawnConfiguredNode,
  execConfiguredNode,
});
