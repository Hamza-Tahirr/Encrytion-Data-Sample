'use strict';

const path = require('node:path');
const { TextDecoder } = require('node:util');

/*
 * This module is the single definition of the inner backup container. Keep the
 * encryption envelope in src/crypto.js; this module owns everything after
 * decryptBackup() and gunzip().
 *
 * Version 2 intentionally replaces the first, loosely documented manifest.
 * Version 1 archives remain identifiable, but must be handled by an explicit
 * legacy reader rather than being guessed into this shape.
 */
const CONTAINER_FORMAT = 'cvbak-container/2';
const DUMP_ENTRY = 'db/dump.sql';
const HEAD_ENTRY = 'logs/audit-head.json';
const UPLOADS_PREFIX = 'uploads/';
const TABLES = Object.freeze(['candidates', 'resumes', 'audit_log', 'audit_chain_head']);

const MAX_FRAME_BYTES = 0xffffffff;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_ENTRIES = 100_000;
const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

class BackupFormatError extends Error {
  constructor(message) {
    super(`Backup format error: ${message}`);
    this.name = 'BackupFormatError';
    this.code = 'ERR_CVBAK_FORMAT';
  }
}

function reject(message) {
  throw new BackupFormatError(message);
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.length > 0;
}

function isWholeNumber(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function entryNameIsSafe(name) {
  if (!isNonEmptyString(name) || name.length > 240) return false;
  if (name.includes('\0') || name.includes('\\')) return false;
  if (path.posix.isAbsolute(name) || /^[A-Za-z]:/.test(name)) return false;
  return !name.split('/').some((segment) => segment === '' || segment === '.' || segment === '..');
}

function validateTableCounts(rowCounts) {
  if (!isObject(rowCounts)) reject('manifest.dump.row_counts must be an object.');
  const names = Object.keys(rowCounts).sort();
  const expected = [...TABLES].sort();
  if (names.length !== expected.length || names.some((name, index) => name !== expected[index])) {
    reject(`manifest.dump.row_counts must name exactly: ${TABLES.join(', ')}.`);
  }
  for (const name of TABLES) {
    if (!isWholeNumber(rowCounts[name])) {
      reject(`manifest.dump.row_counts.${name} must be a non-negative safe integer.`);
    }
  }
}

function validateManifest(manifest, payloads = null) {
  if (!isObject(manifest)) reject('the manifest must be a JSON object.');
  if (manifest.format !== CONTAINER_FORMAT) {
    reject(
      `unsupported manifest format ${JSON.stringify(manifest.format)}; expected ${CONTAINER_FORMAT}.`
    );
  }
  if (!isNonEmptyString(manifest.created_at) || Number.isNaN(Date.parse(manifest.created_at))) {
    reject('manifest.created_at must be a valid date string.');
  }
  if (!isObject(manifest.app) || !isNonEmptyString(manifest.app.name) ||
      !isNonEmptyString(manifest.app.version)) {
    reject('manifest.app must contain non-empty name and version strings.');
  }

  if (!isObject(manifest.db) || !isNonEmptyString(manifest.db.name) ||
      !isNonEmptyString(manifest.db.host) ||
      !Number.isInteger(manifest.db.port) || manifest.db.port < 1 || manifest.db.port > 65535) {
    reject('manifest.db must contain name, host and a port from 1 to 65535.');
  }

  if (!isObject(manifest.dump)) reject('manifest.dump must be an object.');
  if (!['mysqldump binary', 'generated in Node'].includes(manifest.dump.method)) {
    reject('manifest.dump.method is not recognised.');
  }
  if (manifest.dump.includes_routines !== false || manifest.dump.includes_triggers !== false) {
    reject('version 2 dumps must exclude routines and triggers.');
  }
  if (!Array.isArray(manifest.dump.tables) ||
      manifest.dump.tables.length !== TABLES.length ||
      manifest.dump.tables.some((name, index) => name !== TABLES[index])) {
    reject(`manifest.dump.tables must be exactly: ${TABLES.join(', ')}.`);
  }
  validateTableCounts(manifest.dump.row_counts);

  if (!isObject(manifest.uploads) || !isNonEmptyString(manifest.uploads.dir) ||
      !isWholeNumber(manifest.uploads.count) || !isWholeNumber(manifest.uploads.bytes) ||
      manifest.uploads.not_encrypted !== 0) {
    reject(
      'manifest.uploads must contain dir, non-negative count/bytes, and not_encrypted: 0.'
    );
  }

  if (!isObject(manifest.audit_head) || typeof manifest.audit_head.included !== 'boolean') {
    reject('manifest.audit_head.included must be boolean.');
  }
  if (manifest.audit_head.included && !isWholeNumber(manifest.audit_head.seq)) {
    reject('an included audit head must have a non-negative integer seq.');
  }

  if (!Array.isArray(manifest.entries)) reject('manifest.entries must be an array.');
  if (!isWholeNumber(manifest.entry_count) ||
      manifest.entry_count !== manifest.entries.length) {
    reject('manifest.entry_count must equal manifest.entries.length.');
  }
  if (manifest.entries.length > MAX_ENTRIES) {
    reject(`the manifest contains more than ${MAX_ENTRIES} entries.`);
  }

  const names = new Set();
  let dumpCount = 0;
  let headCount = 0;
  let uploadCount = 0;
  let uploadBytes = 0;

  for (let index = 0; index < manifest.entries.length; index += 1) {
    const entry = manifest.entries[index];
    if (!isObject(entry) || !entryNameIsSafe(entry.name)) {
      reject(`manifest.entries[${index}] has an unsafe or missing name.`);
    }
    if (names.has(entry.name)) reject(`duplicate archive entry ${JSON.stringify(entry.name)}.`);
    names.add(entry.name);

    if (!isWholeNumber(entry.bytes) || entry.bytes > MAX_FRAME_BYTES) {
      reject(`manifest entry ${JSON.stringify(entry.name)} has an invalid byte length.`);
    }

    if (entry.name === DUMP_ENTRY) {
      dumpCount += 1;
      if (entry.encrypted !== undefined) {
        reject(`${DUMP_ENTRY} must not carry an encrypted flag.`);
      }
    } else if (entry.name === HEAD_ENTRY) {
      headCount += 1;
      if (entry.encrypted !== undefined) {
        reject(`${HEAD_ENTRY} must not carry an encrypted flag.`);
      }
    } else if (entry.name.startsWith(UPLOADS_PREFIX)) {
      const filename = entry.name.slice(UPLOADS_PREFIX.length);
      if (!filename || filename.includes('/')) {
        reject(`upload entry ${JSON.stringify(entry.name)} must contain one flat filename.`);
      }
      if (entry.encrypted !== true) {
        reject(`upload entry ${JSON.stringify(entry.name)} is not marked encrypted.`);
      }
      uploadCount += 1;
      uploadBytes += entry.bytes;
    } else {
      reject(`version 2 does not recognise archive entry ${JSON.stringify(entry.name)}.`);
    }
  }

  if (dumpCount !== 1) reject(`the archive must contain exactly one ${DUMP_ENTRY}.`);
  if (headCount > 1) reject(`the archive may contain at most one ${HEAD_ENTRY}.`);
  if (manifest.audit_head.included !== (headCount === 1)) {
    reject('manifest.audit_head.included disagrees with the head entry.');
  }
  if (manifest.uploads.count !== uploadCount || manifest.uploads.bytes !== uploadBytes) {
    reject('manifest.uploads count/bytes disagree with the upload entries.');
  }

  if (payloads !== null) {
    if (!Array.isArray(payloads) || payloads.length !== manifest.entries.length) {
      reject('the payload count disagrees with manifest.entries.');
    }
    for (let index = 0; index < payloads.length; index += 1) {
      const payload = payloads[index];
      if (!Buffer.isBuffer(payload)) reject(`payload ${index} is not a Buffer.`);
      if (payload.length !== manifest.entries[index].bytes) {
        reject(
          `${manifest.entries[index].name} is ${payload.length} bytes, ` +
            `but the manifest declares ${manifest.entries[index].bytes}.`
        );
      }
    }
  }

  return manifest;
}

function frame(buffer) {
  if (!Buffer.isBuffer(buffer)) reject('an archive frame was not a Buffer.');
  if (buffer.length > MAX_FRAME_BYTES) {
    reject(`a frame is ${buffer.length} bytes; the maximum is ${MAX_FRAME_BYTES}.`);
  }
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(buffer.length, 0);
  return [length, buffer];
}

function packContainer(manifest, entries) {
  if (!Array.isArray(entries)) reject('entries must be an array.');
  validateManifest(manifest);
  const payloads = entries.map((entry, index) => {
    if (!isObject(entry) || !Buffer.isBuffer(entry.bytes)) {
      reject(`entries[${index}] must contain a Buffer in bytes.`);
    }
    if (!manifest.entries[index] || entry.name !== manifest.entries[index].name) {
      reject(`entries[${index}] does not match the manifest order.`);
    }
    return entry.bytes;
  });

  validateManifest(manifest, payloads);
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');
  if (manifestBytes.length > MAX_MANIFEST_BYTES) {
    reject(`the manifest exceeds ${MAX_MANIFEST_BYTES} bytes.`);
  }

  const chunks = [...frame(manifestBytes)];
  for (const payload of payloads) chunks.push(...frame(payload));
  return Buffer.concat(chunks);
}

function readFrames(container) {
  if (!Buffer.isBuffer(container)) reject('the container must be a Buffer.');
  const frames = [];
  let offset = 0;

  while (offset < container.length) {
    if (frames.length > MAX_ENTRIES) reject(`the archive exceeds ${MAX_ENTRIES} entries.`);
    if (offset + 4 > container.length) reject('stray bytes remain after the final frame.');
    const length = container.readUInt32BE(offset);
    offset += 4;
    if (offset + length > container.length) {
      reject(`a frame declares ${length} bytes but only ${container.length - offset} remain.`);
    }
    frames.push(container.subarray(offset, offset + length));
    offset += length;
  }
  if (frames.length === 0) reject('the container has no manifest frame.');
  if (frames[0].length > MAX_MANIFEST_BYTES) {
    reject(`the manifest exceeds ${MAX_MANIFEST_BYTES} bytes.`);
  }
  return frames;
}

function unpackContainer(container) {
  const frames = readFrames(container);
  let manifest;
  try {
    manifest = JSON.parse(utf8Fatal.decode(frames[0]));
  } catch (err) {
    reject(`the manifest is not valid UTF-8 JSON (${err.message}).`);
  }

  const payloads = frames.slice(1);
  validateManifest(manifest, payloads);
  const entries = payloads.map((data, index) => ({
    ...manifest.entries[index],
    data,
  }));
  return { manifest, entries };
}

module.exports = {
  BackupFormatError,
  CONTAINER_FORMAT,
  DUMP_ENTRY,
  HEAD_ENTRY,
  UPLOADS_PREFIX,
  TABLES,
  MAX_FRAME_BYTES,
  entryNameIsSafe,
  validateManifest,
  packContainer,
  unpackContainer,
};
