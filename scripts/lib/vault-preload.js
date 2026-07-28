/**
 * vault-preload.js
 * ---------------------------------------------------------------------------
 * Loaded by Node before the real command entry point.
 *
 * The parent vault launcher sends decrypted configuration through one inherited
 * anonymous pipe.  This preload consumes that pipe synchronously, installs an
 * immutable in-memory registry, removes launcher controls from process.env, and
 * only then allows the requested entry point to load.
 */

'use strict';

const fs = require('node:fs');
const { TextDecoder } = require('node:util');
const {
  MAX_PIPE_BYTES,
  installRuntimeConfig,
} = require('../../src/config-source');

const PIPE_ENV_NAME = 'CV_CONFIG_PIPE_FD';
const EXPECTED_FD = 3;
const READ_CHUNK_BYTES = 16 * 1024;

function wipe(buffer) {
  if (Buffer.isBuffer(buffer)) buffer.fill(0);
}

function readBoundedPipe(fd) {
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const chunk = Buffer.alloc(READ_CHUNK_BYTES);
      let count;
      try {
        count = fs.readSync(fd, chunk, 0, chunk.length, null);
      } catch {
        wipe(chunk);
        throw new Error('Secure configuration pipe could not be read.');
      }

      if (count === 0) {
        wipe(chunk);
        break;
      }
      if (total + count > MAX_PIPE_BYTES) {
        wipe(chunk);
        throw new Error('Secure configuration pipe exceeded its size limit.');
      }

      total += count;
      chunks.push(chunk.subarray(0, count));
    }

    if (total === 0) {
      throw new Error('Secure configuration pipe was empty.');
    }
    return Buffer.concat(chunks, total);
  } finally {
    for (const chunk of chunks) wipe(chunk);
  }
}

function deleteEnvironmentKeyCaseInsensitive(key) {
  const wanted = key.toUpperCase();
  for (const candidate of Object.keys(process.env)) {
    if (candidate.toUpperCase() === wanted) {
      delete process.env[candidate];
    }
  }
}

function scrubEnvironment(payload) {
  for (const scope of [payload.app, payload.admin]) {
    if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) continue;
    for (const key of Object.keys(scope)) {
      deleteEnvironmentKeyCaseInsensitive(key);
    }
  }

  for (const control of [
    PIPE_ENV_NAME,
    'CV_ALLOW_SYNTHETIC_CONFIG',
    'NODE_OPTIONS',
    'NODE_PATH',
    'NODE_DEBUG',
    'MYSQL_PWD',
    'DOTENV_CONFIG_PATH',
    'DOTENV_CONFIG_ENCODING',
    'DOTENV_CONFIG_DEBUG',
    'DOTENV_CONFIG_OVERRIDE',
  ]) {
    deleteEnvironmentKeyCaseInsensitive(control);
  }
}

function loadRuntimeConfiguration() {
  const descriptorText = process.env[PIPE_ENV_NAME];
  deleteEnvironmentKeyCaseInsensitive(PIPE_ENV_NAME);

  if (descriptorText !== String(EXPECTED_FD)) {
    throw new Error('Secure configuration pipe descriptor is invalid.');
  }

  let encoded;
  let decoded;
  let payload;
  try {
    encoded = readBoundedPipe(EXPECTED_FD);
  } finally {
    try {
      fs.closeSync(EXPECTED_FD);
    } catch {
      // The descriptor may already have closed after an I/O failure.
    }
  }

  try {
    try {
      decoded = new TextDecoder('utf-8', { fatal: true }).decode(encoded);
      payload = JSON.parse(decoded);
    } catch {
      throw new Error('Secure configuration payload is invalid.');
    }

    scrubEnvironment(payload);
    installRuntimeConfig(payload);
  } finally {
    wipe(encoded);
    decoded = '';
    payload = null;
  }
}

loadRuntimeConfiguration();
