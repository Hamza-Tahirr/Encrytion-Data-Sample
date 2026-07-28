#!/usr/bin/env node
/**
 * Inspect or restore an encrypted .cvbak archive.
 *
 * Default mode is read-only:
 *   npm run db:restore -- --file backups/name.cvbak
 *
 * Mutation requires the explicit --apply flag and the application server must
 * be stopped:
 *   npm run db:restore -- --file backups/name.cvbak --apply
 *
 * --force is additionally required if an archived upload would replace bytes
 * already present under the same stored filename.
 *
 * Security boundary: the SQL dump is NEVER executed. Even an authenticated
 * archive can have been produced by another key holder, and handing arbitrary
 * SQL to an administrator would turn the backup key into database-admin access.
 * This reader accepts only MySQL literal INSERT rows, validates them
 * cryptographically, and restores them with prepared statements.
 */

'use strict';

const fsp = require('node:fs/promises');
const path = require('node:path');
const net = require('node:net');
const zlib = require('node:zlib');
const { TextDecoder } = require('node:util');
const mysql = require('mysql2/promise');

const cryptoModule = require('../src/crypto');
const backupFormat = require('./lib/backup-format');
const { loadAdminCredentials } = require('./lib/admin-db');

const ARCHIVE_SUFFIX = '.cvbak';
const LEGACY_CONTAINER_FORMAT = 'cvbak-container/1';
const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

const TABLE_COLUMNS = Object.freeze({
  candidates: Object.freeze([
    'id',
    'first_name_ct',
    'first_name_iv',
    'last_name_ct',
    'last_name_iv',
    'email_ct',
    'email_iv',
    'email_blind_index',
    'row_mac',
    'created_at',
    'updated_at',
  ]),
  resumes: Object.freeze([
    'id',
    'candidate_id',
    'original_filename_ct',
    'original_filename_iv',
    'stored_filename',
    'file_extension',
    'mime_type',
    'file_size_bytes',
    'encrypted_size_bytes',
    'content_fingerprint',
    'file_mac',
    'row_mac',
    'uploaded_at',
  ]),
  audit_log: Object.freeze([
    'seq',
    'occurred_at',
    'event_type',
    'outcome',
    'actor_ct',
    'actor_iv',
    'actor_blind_index',
    'session_id',
    'ip_ct',
    'ip_iv',
    'user_agent_ct',
    'user_agent_iv',
    'detail_ct',
    'detail_iv',
    'row_mac',
    'prev_hash',
    'entry_hash',
  ]),
  audit_chain_head: Object.freeze([
    'id',
    'last_seq',
    'last_entry_hash',
    'head_mac',
    'updated_at',
  ]),
});

const TABLES = Object.freeze(Object.keys(TABLE_COLUMNS));
const INSERT_ORDER = Object.freeze([
  'candidates',
  'resumes',
  'audit_log',
  'audit_chain_head',
]);
const DELETE_ORDER = Object.freeze([
  'audit_log',
  'resumes',
  'candidates',
  'audit_chain_head',
]);

class RestoreError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RestoreError';
    this.code = 'ERR_CVBAK_RESTORE';
  }
}

function refuse(message) {
  throw new RestoreError(message);
}

function bytes(value) {
  const n = Number(value) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function parseArgs(argv) {
  const options = { file: null, apply: false, force: false, help: false };
  const seen = new Set();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      if (seen.has('help')) refuse('Duplicate --help option.');
      seen.add('help');
      options.help = true;
    } else if (arg === '--apply') {
      if (seen.has('apply')) refuse('Duplicate --apply option.');
      seen.add('apply');
      options.apply = true;
    } else if (arg === '--force') {
      if (seen.has('force')) refuse('Duplicate --force option.');
      seen.add('force');
      options.force = true;
    }
    else if (arg === '--file') {
      if (seen.has('file')) refuse('Duplicate --file option.');
      seen.add('file');
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) refuse('--file requires a path.');
      options.file = value;
      index += 1;
    } else if (arg.startsWith('--file=')) {
      if (seen.has('file')) refuse('Duplicate --file option.');
      seen.add('file');
      options.file = arg.slice('--file='.length);
      if (!options.file) refuse('--file requires a path.');
    } else {
      refuse(`Unknown option "${arg}". Run with --help.`);
    }
  }
  if (options.force && !options.apply) refuse('--force is valid only together with --apply.');
  if (options.help && seen.size > 1) refuse('--help cannot be combined with restore options.');
  return options;
}

function printHelp() {
  console.log(`
Restore an authenticated, encrypted CV Collector backup

  npm run db:restore
  npm run db:restore -- --file backups/name.cvbak
  npm run db:restore -- --file backups/name.cvbak --apply
  npm run db:restore -- --file backups/name.cvbak --apply --force

  --file PATH   archive, or directory whose newest .cvbak should be used
  --apply       replace the four application tables and restore archived files
  --force       permit replacement of an existing, different encrypted upload
  --help        show this text without reading configuration or the database

Without --apply the command only authenticates, decrypts, parses and validates.
The restore uses literal rows plus prepared statements; dump SQL is never run.
Stop the web server before --apply. Views/procedures stay sourced from db/*.sql.
`);
}

async function newestArchive(directory) {
  let names;
  try {
    names = await fsp.readdir(directory);
  } catch (err) {
    if (err.code === 'ENOENT') refuse(`Backup directory does not exist: ${directory}`);
    throw err;
  }

  const files = [];
  for (const name of names) {
    if (!name.toLowerCase().endsWith(ARCHIVE_SUFFIX)) continue;
    const fullPath = path.join(directory, name);
    const stat = await fsp.stat(fullPath).catch(() => null);
    if (stat && stat.isFile()) files.push({ fullPath, mtimeMs: stat.mtimeMs });
  }
  if (files.length === 0) refuse(`No ${ARCHIVE_SUFFIX} files found in ${directory}.`);
  files.sort((left, right) => right.mtimeMs - left.mtimeMs);
  return files[0].fullPath;
}

async function resolveArchive(requested, backupDirectory) {
  if (!requested) return newestArchive(backupDirectory);
  const resolved = path.resolve(requested);
  const stat = await fsp.stat(resolved).catch((err) => {
    if (err.code === 'ENOENT') refuse(`Archive path does not exist: ${resolved}`);
    throw err;
  });
  return stat.isDirectory() ? newestArchive(resolved) : resolved;
}

function hasMagic(buffer, magic) {
  return (
    Buffer.isBuffer(buffer) &&
    buffer.length >= magic.length &&
    buffer.subarray(0, magic.length).equals(magic)
  );
}

function readLegacyFrames(container) {
  if (!Buffer.isBuffer(container)) refuse('Legacy backup container is not binary.');
  const frames = [];
  let offset = 0;
  while (offset < container.length) {
    if (frames.length > 100_000) refuse('Legacy backup contains too many entries.');
    if (offset + 4 > container.length) refuse('Legacy backup has a truncated frame header.');
    const length = container.readUInt32BE(offset);
    offset += 4;
    if (offset + length > container.length) refuse('Legacy backup has a truncated frame.');
    frames.push(container.subarray(offset, offset + length));
    offset += length;
  }
  if (frames.length === 0 || frames[0].length > 4 * 1024 * 1024) {
    refuse('Legacy backup has no usable manifest.');
  }
  return frames;
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function validateCounts(rowCounts) {
  if (!isObject(rowCounts)) refuse('Manifest row_counts is missing.');
  const names = Object.keys(rowCounts).sort();
  if (
    names.length !== TABLES.length ||
    names.some((name, index) => name !== [...TABLES].sort()[index])
  ) {
    refuse(`Manifest must count exactly these tables: ${TABLES.join(', ')}.`);
  }
  for (const table of TABLES) {
    if (!isCount(rowCounts[table])) refuse(`Invalid row count for ${table}.`);
  }
}

function unpackLegacy(container) {
  const frames = readLegacyFrames(container);
  let manifest;
  try {
    manifest = JSON.parse(utf8Fatal.decode(frames[0]));
  } catch (err) {
    refuse(`Legacy manifest is not valid UTF-8 JSON: ${err.message}`);
  }

  if (!isObject(manifest) || manifest.format !== LEGACY_CONTAINER_FORMAT) {
    refuse('Unsupported legacy backup container format.');
  }
  if (!isObject(manifest.db) || typeof manifest.db.name !== 'string') {
    refuse('Legacy manifest database metadata is invalid.');
  }
  if (!isObject(manifest.dump)) refuse('Legacy manifest dump metadata is invalid.');
  validateCounts(manifest.dump.row_counts);
  if (
    !isObject(manifest.uploads) ||
    !isCount(manifest.uploads.count) ||
    !isCount(manifest.uploads.bytes) ||
    manifest.uploads.not_encrypted !== 0
  ) {
    refuse('Legacy manifest upload inventory is invalid or contains plaintext files.');
  }
  if (
    !Array.isArray(manifest.entries) ||
    manifest.entry_count !== manifest.entries.length ||
    frames.length !== manifest.entries.length + 1
  ) {
    refuse('Legacy manifest entry count disagrees with the archive.');
  }

  const names = new Set();
  let dumpCount = 0;
  let headCount = 0;
  let uploadCount = 0;
  let uploadBytes = 0;
  const entries = manifest.entries.map((entry, index) => {
    if (
      !isObject(entry) ||
      !backupFormat.entryNameIsSafe(entry.name) ||
      !isCount(entry.bytes) ||
      entry.bytes !== frames[index + 1].length
    ) {
      refuse(`Legacy manifest entry ${index} is invalid.`);
    }
    if (names.has(entry.name)) refuse(`Duplicate legacy entry: ${entry.name}`);
    names.add(entry.name);

    if (entry.name === backupFormat.DUMP_ENTRY) dumpCount += 1;
    else if (entry.name === backupFormat.HEAD_ENTRY) headCount += 1;
    else if (entry.name.startsWith(backupFormat.UPLOADS_PREFIX)) {
      const filename = entry.name.slice(backupFormat.UPLOADS_PREFIX.length);
      if (!filename || filename.includes('/') || entry.encrypted !== true) {
        refuse(`Unsafe or non-encrypted legacy upload entry: ${entry.name}`);
      }
      uploadCount += 1;
      uploadBytes += entry.bytes;
    } else {
      refuse(`Unknown legacy archive entry: ${entry.name}`);
    }

    return { ...entry, data: frames[index + 1] };
  });

  if (dumpCount !== 1 || headCount > 1) refuse('Legacy archive dump/head inventory is invalid.');
  if (
    uploadCount !== manifest.uploads.count ||
    uploadBytes !== manifest.uploads.bytes ||
    Boolean(headCount) !== Boolean(manifest.audit_head && manifest.audit_head.included)
  ) {
    refuse('Legacy archive entries disagree with the manifest inventory.');
  }
  return { manifest, entries, legacy: true };
}

async function openArchive(archivePath, keys) {
  const sealed = await fsp.readFile(archivePath);
  const v2 = hasMagic(sealed, cryptoModule.BACKUP_MAGIC);
  const v1 = hasMagic(sealed, cryptoModule.BACKUP_MAGIC_V1);
  if (!v2 && !v1) {
    refuse('The selected file is not a CVBAK v1/v2 encrypted backup.');
  }

  let compressed;
  try {
    compressed = cryptoModule.decryptBackup(keys, sealed);
  } catch (err) {
    refuse(
      `Backup authentication failed: ${err.message} ` +
        'Use the key that existed when this archive was created.'
    );
  }

  let container;
  try {
    container = zlib.gunzipSync(compressed);
  } catch (err) {
    refuse(`Authenticated backup payload is not valid gzip: ${err.message}`);
  }

  let unpacked;
  if (v2) {
    try {
      unpacked = { ...backupFormat.unpackContainer(container), legacy: false };
    } catch (err) {
      refuse(err.message);
    }
  } else {
    unpacked = unpackLegacy(container);
  }
  return {
    ...unpacked,
    sealedBytes: sealed.length,
    containerBytes: container.length,
  };
}

function manifestInfo(archive) {
  const manifest = archive.manifest;
  const rowCounts = manifest.dump.row_counts;
  validateCounts(rowCounts);
  return {
    format: manifest.format,
    createdAt: manifest.created_at,
    sourceDatabase: manifest.db.name,
    sourceHost: `${manifest.db.host}:${manifest.db.port}`,
    rowCounts,
    uploadCount: manifest.uploads.count,
    uploadBytes: manifest.uploads.bytes,
    auditHead: manifest.audit_head,
  };
}

function stripLeadingComments(statement) {
  let value = statement;
  while (true) {
    const before = value;
    value = value.replace(/^\s*--[^\r\n]*(?:\r?\n|$)/, '');
    value = value.replace(/^\s*#[^\r\n]*(?:\r?\n|$)/, '');
    value = value.replace(/^\s*\/\*[\s\S]*?\*\//, '');
    if (value === before) return value.trim();
  }
}

/**
 * Split SQL without being confused by semicolons inside quoted text/comments.
 * Statements other than INSERT are ignored later and are never sent to MySQL.
 */
function splitSqlStatements(sql) {
  const statements = [];
  let start = 0;
  let state = 'normal';

  for (let index = 0; index < sql.length; index += 1) {
    const char = sql[index];
    const next = sql[index + 1];

    if (state === 'single') {
      if (char === '\\') index += 1;
      else if (char === "'" && next === "'") index += 1;
      else if (char === "'") state = 'normal';
      continue;
    }
    if (state === 'double') {
      if (char === '\\') index += 1;
      else if (char === '"' && next === '"') index += 1;
      else if (char === '"') state = 'normal';
      continue;
    }
    if (state === 'backtick') {
      if (char === '`' && next === '`') index += 1;
      else if (char === '`') state = 'normal';
      continue;
    }
    if (state === 'line-comment') {
      if (char === '\n') state = 'normal';
      continue;
    }
    if (state === 'block-comment') {
      if (char === '*' && next === '/') {
        state = 'normal';
        index += 1;
      }
      continue;
    }

    if (char === "'") state = 'single';
    else if (char === '"') state = 'double';
    else if (char === '`') state = 'backtick';
    else if (char === '#') state = 'line-comment';
    else if (char === '-' && next === '-' && /\s/.test(sql[index + 2] || '')) {
      state = 'line-comment';
      index += 1;
    } else if (char === '/' && next === '*') {
      state = 'block-comment';
      index += 1;
    } else if (char === ';') {
      statements.push(sql.slice(start, index));
      start = index + 1;
    }
  }

  if (state !== 'normal' && state !== 'line-comment') {
    refuse(`SQL dump ends inside an unterminated ${state}.`);
  }
  const trailing = sql.slice(start);
  if (stripLeadingComments(trailing) !== '') statements.push(trailing);
  return statements;
}

function unquoteIdentifier(token) {
  const value = token.trim();
  if (/^[A-Za-z0-9_]+$/.test(value)) return value;
  if (/^`(?:``|[^`])+`$/.test(value)) return value.slice(1, -1).replace(/``/g, '`');
  refuse(`Invalid SQL identifier in dump: ${value.slice(0, 80)}`);
}

function decodeQuoted(text, cursor) {
  const quote = text[cursor.index];
  cursor.index += 1;
  let output = '';
  const escapes = {
    '0': '\0',
    b: '\b',
    n: '\n',
    r: '\r',
    t: '\t',
    Z: '\x1a',
  };

  while (cursor.index < text.length) {
    const char = text[cursor.index++];
    if (char === quote) {
      if (text[cursor.index] === quote) {
        output += quote;
        cursor.index += 1;
        continue;
      }
      return output;
    }
    if (char === '\\') {
      if (cursor.index >= text.length) refuse('SQL string ends after a backslash.');
      const escaped = text[cursor.index++];
      output += Object.prototype.hasOwnProperty.call(escapes, escaped)
        ? escapes[escaped]
        : escaped;
    } else {
      output += char;
    }
  }
  refuse('Unterminated SQL string literal.');
}

function skipWhitespace(text, cursor) {
  while (cursor.index < text.length && /\s/.test(text[cursor.index])) cursor.index += 1;
}

function parseLiteral(text, cursor) {
  skipWhitespace(text, cursor);
  const rest = text.slice(cursor.index);

  if (text[cursor.index] === "'" || text[cursor.index] === '"') {
    return decodeQuoted(text, cursor);
  }

  const xHex = /^X'([0-9a-fA-F]*)'/i.exec(rest);
  if (xHex) {
    if (xHex[1].length % 2 !== 0) refuse('Odd-length X-hex literal in dump.');
    cursor.index += xHex[0].length;
    return Buffer.from(xHex[1], 'hex');
  }

  const zeroHex = /^0x([0-9a-fA-F]+)/i.exec(rest);
  if (zeroHex) {
    if (zeroHex[1].length % 2 !== 0) refuse('Odd-length 0x hex literal in dump.');
    cursor.index += zeroHex[0].length;
    return Buffer.from(zeroHex[1], 'hex');
  }

  const nullValue = /^NULL\b/i.exec(rest);
  if (nullValue) {
    cursor.index += nullValue[0].length;
    return null;
  }

  const integer = /^-?\d+\b/.exec(rest);
  if (integer) {
    cursor.index += integer[0].length;
    const number = Number(integer[0]);
    return Number.isSafeInteger(number) ? number : integer[0];
  }

  refuse(`Only literal INSERT values are accepted; found: ${rest.slice(0, 60)}`);
}

function parseTuples(text, columnCount) {
  const cursor = { index: 0 };
  const rows = [];
  skipWhitespace(text, cursor);
  if (cursor.index === text.length) refuse('VALUES must contain at least one row.');

  while (cursor.index < text.length) {
    if (text[cursor.index] !== '(') refuse('VALUES must contain parenthesised rows.');
    cursor.index += 1;
    const values = [];
    for (let column = 0; column < columnCount; column += 1) {
      values.push(parseLiteral(text, cursor));
      skipWhitespace(text, cursor);
      if (column + 1 < columnCount) {
        if (text[cursor.index] !== ',') refuse('Missing comma between INSERT values.');
        cursor.index += 1;
      }
    }
    skipWhitespace(text, cursor);
    if (text[cursor.index] !== ')') refuse('INSERT row has too many/few values.');
    cursor.index += 1;
    rows.push(values);

    skipWhitespace(text, cursor);
    if (cursor.index === text.length) break;
    if (text[cursor.index] !== ',') refuse('Unexpected text after INSERT row.');
    cursor.index += 1;
    skipWhitespace(text, cursor);
    if (cursor.index === text.length) refuse('Trailing comma after final INSERT row.');
  }
  return rows;
}

function parseInsert(statement, defaultColumns = null) {
  const match = /^INSERT\s+INTO\s+(`(?:``|[^`])+`|[A-Za-z0-9_]+)\s+([\s\S]+)$/i.exec(
    statement
  );
  if (!match) refuse('Unsupported INSERT syntax in authenticated dump.');
  const table = unquoteIdentifier(match[1]);
  if (!TABLE_COLUMNS[table]) refuse(`Dump attempts to insert into unknown table ${table}.`);

  let remainder = match[2].trim();
  let columns = null;
  if (remainder.startsWith('(')) {
    const close = remainder.indexOf(')');
    if (close < 0) refuse(`Unterminated column list for ${table}.`);
    columns = remainder
      .slice(1, close)
      .split(',')
      .map(unquoteIdentifier);
    remainder = remainder.slice(close + 1).trim();
  }

  const valuesMatch = /^VALUES\b([\s\S]*)$/i.exec(remainder);
  if (!valuesMatch) refuse(`Only INSERT ... VALUES is accepted for ${table}.`);
  const expected = TABLE_COLUMNS[table];
  const actualColumns = columns || (defaultColumns && defaultColumns[table]);
  if (!actualColumns) {
    refuse(
      `INSERT for ${table} omits its column list and the dump has no trusted ` +
        'CREATE TABLE column order.'
    );
  }
  if (
    actualColumns.length !== expected.length ||
    new Set(actualColumns).size !== actualColumns.length ||
    actualColumns.some((name) => !expected.includes(name))
  ) {
    refuse(`INSERT column set for ${table} does not match the application schema.`);
  }

  const tuples = parseTuples(valuesMatch[1].trim(), actualColumns.length);
  return tuples.map((tuple) => {
    const byName = Object.create(null);
    actualColumns.forEach((name, index) => {
      byName[name] = tuple[index];
    });
    return expected.map((name) => byName[name]);
  });
}

function splitTopLevelCommaList(text) {
  const parts = [];
  let start = 0;
  let depth = 0;
  let state = 'normal';
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    const next = text[index + 1];
    if (state === 'single' || state === 'double') {
      const quote = state === 'single' ? "'" : '"';
      if (char === '\\') index += 1;
      else if (char === quote && next === quote) index += 1;
      else if (char === quote) state = 'normal';
      continue;
    }
    if (state === 'backtick') {
      if (char === '`' && next === '`') index += 1;
      else if (char === '`') state = 'normal';
      continue;
    }
    if (char === "'") state = 'single';
    else if (char === '"') state = 'double';
    else if (char === '`') state = 'backtick';
    else if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    else if (char === ',' && depth === 0) {
      parts.push(text.slice(start, index));
      start = index + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function createTableColumns(statement) {
  const match =
    /^CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(`(?:``|[^`])+`|[A-Za-z0-9_]+)\s*\(([\s\S]*)\)\s*(?:ENGINE\b[\s\S]*)?$/i.exec(
      statement
    );
  if (!match) return null;
  const table = unquoteIdentifier(match[1]);
  if (!TABLE_COLUMNS[table]) return null;
  const columns = splitTopLevelCommaList(match[2])
    .map((definition) => /^\s*(`(?:``|[^`])+`)/.exec(definition))
    .filter(Boolean)
    .map((column) => unquoteIdentifier(column[1]));
  const expected = TABLE_COLUMNS[table];
  if (
    columns.length !== expected.length ||
    new Set(columns).size !== columns.length ||
    columns.some((column) => !expected.includes(column))
  ) {
    refuse(`CREATE TABLE column set for ${table} does not match the application schema.`);
  }
  return { table, columns };
}

function parseDump(dumpBytes, expectedCounts) {
  let sql;
  try {
    sql = utf8Fatal.decode(dumpBytes);
  } catch (err) {
    refuse(`db/dump.sql is not valid UTF-8: ${err.message}`);
  }

  const statements = splitSqlStatements(sql).map(stripLeadingComments);
  const defaultColumns = Object.create(null);
  for (const statement of statements) {
    if (!/^CREATE\s+TABLE\b/i.test(statement)) continue;
    const parsed = createTableColumns(statement);
    if (parsed) defaultColumns[parsed.table] = parsed.columns;
  }

  const rows = Object.fromEntries(TABLES.map((table) => [table, []]));
  for (const statement of statements) {
    if (!/^INSERT\b/i.test(statement)) continue;
    const tableMatch = /^INSERT\s+INTO\s+(`(?:``|[^`])+`|[A-Za-z0-9_]+)/i.exec(statement);
    if (!tableMatch) refuse('An INSERT in the dump could not be assigned to a table.');
    const table = unquoteIdentifier(tableMatch[1]);
    const parsed = parseInsert(statement, defaultColumns);
    rows[table].push(...parsed);
    if (rows[table].length > expectedCounts[table]) {
      refuse(`Dump contains more ${table} rows than its authenticated manifest.`);
    }
  }

  for (const table of TABLES) {
    if (rows[table].length !== expectedCounts[table]) {
      refuse(
        `Dump contains ${rows[table].length} ${table} rows; manifest requires ` +
          `${expectedCounts[table]}.`
      );
    }
  }
  return rows;
}

function rowObject(table, values) {
  return Object.fromEntries(TABLE_COLUMNS[table].map((name, index) => [name, values[index]]));
}

function validMac(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

function candidateMac(keys, row) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    row.email_blind_index,
    row.first_name_iv,
    row.first_name_ct,
    row.last_name_iv,
    row.last_name_ct,
    row.email_iv,
    row.email_ct,
  ]);
}

function resumeMac(keys, row) {
  return cryptoModule.computeRowMac(keys, [
    'resume',
    String(row.candidate_id),
    row.stored_filename,
    row.original_filename_iv,
    row.original_filename_ct,
    row.content_fingerprint,
    row.file_mac,
    String(row.file_size_bytes),
  ]);
}

function canonicalAuditParts(row) {
  return [
    String(row.seq),
    String(row.occurred_at),
    row.event_type,
    row.outcome,
    row.actor_ct,
    row.actor_iv,
    row.actor_blind_index,
    row.session_id,
    row.ip_ct,
    row.ip_iv,
    row.user_agent_ct,
    row.user_agent_iv,
    row.detail_ct,
    row.detail_iv,
  ];
}

function parseArchivedHead(entry, manifestHead, keys, auditRows) {
  if (!entry) {
    if (auditRows.length > 0) refuse('Non-empty audit log has no external signed head.');
    return null;
  }

  let head;
  try {
    head = JSON.parse(utf8Fatal.decode(entry.data));
  } catch (err) {
    refuse(`Archived audit head is not valid UTF-8 JSON: ${err.message}`);
  }
  if (
    !isObject(head) ||
    !Number.isSafeInteger(head.seq) ||
    head.seq < 0 ||
    !validMac(head.entry_hash) ||
    !validMac(head.head_mac)
  ) {
    refuse('Archived audit head has an invalid seq/hash/MAC shape.');
  }
  if (!cryptoModule.macMatches(
    head.head_mac,
    cryptoModule.signAuditHead(keys, head.seq, head.entry_hash)
  )) {
    refuse('Archived audit head signature does not verify with this key.');
  }
  if (!manifestHead || manifestHead.included !== true || manifestHead.seq !== head.seq) {
    refuse('Archived audit head disagrees with the manifest.');
  }

  const expectedSeq = auditRows.length ? Number(auditRows[auditRows.length - 1].seq) : 0;
  const expectedHash = auditRows.length
    ? auditRows[auditRows.length - 1].entry_hash
    : cryptoModule.AUDIT_GENESIS_HASH;
  if (head.seq !== expectedSeq || !cryptoModule.macMatches(head.entry_hash, expectedHash)) {
    refuse('Archived external head does not match the audit_log tail.');
  }
  return head;
}

function validateArchiveRows(archive, info, rows, keys) {
  const objects = Object.fromEntries(
    TABLES.map((table) => [table, rows[table].map((values) => rowObject(table, values))])
  );

  const candidateIds = new Set();
  for (const row of objects.candidates) {
    if (!Number.isSafeInteger(Number(row.id)) || candidateIds.has(Number(row.id))) {
      refuse('Candidate IDs are invalid or duplicated in the archive.');
    }
    candidateIds.add(Number(row.id));
    if (!cryptoModule.macMatches(row.row_mac, candidateMac(keys, row))) {
      refuse(`Candidate row ${row.id} fails its keyed integrity check.`);
    }
    try {
      cryptoModule.decryptField(keys, row.first_name_ct, row.first_name_iv);
      cryptoModule.decryptField(keys, row.last_name_ct, row.last_name_iv);
      const email = cryptoModule.decryptField(keys, row.email_ct, row.email_iv);
      if (!cryptoModule.macMatches(row.email_blind_index, cryptoModule.blindIndex(keys, email))) {
        refuse(`Candidate row ${row.id} has an invalid email blind index.`);
      }
    } catch (err) {
      refuse(`Candidate row ${row.id} cannot be decrypted: ${err.message}`);
    }
  }

  const entriesByName = new Map(archive.entries.map((entry) => [entry.name, entry]));
  const referencedUploads = new Set();
  const resumeIds = new Set();
  for (const row of objects.resumes) {
    const resumeId = Number(row.id);
    if (
      !Number.isSafeInteger(resumeId) ||
      resumeIds.has(resumeId) ||
      !candidateIds.has(Number(row.candidate_id))
    ) {
      refuse(`Resume row ${row.id} has an invalid ID or candidate reference.`);
    }
    resumeIds.add(resumeId);
    if (!cryptoModule.macMatches(row.row_mac, resumeMac(keys, row))) {
      refuse(`Resume row ${row.id} fails its keyed integrity check.`);
    }
    if (
      typeof row.stored_filename !== 'string' ||
      path.basename(row.stored_filename) !== row.stored_filename ||
      row.stored_filename === ''
    ) {
      refuse(`Resume row ${row.id} has an unsafe stored filename.`);
    }
    try {
      cryptoModule.decryptField(
        keys,
        row.original_filename_ct,
        row.original_filename_iv
      );
    } catch (err) {
      refuse(`Resume row ${row.id} filename cannot be decrypted: ${err.message}`);
    }

    const entryName = `${backupFormat.UPLOADS_PREFIX}${row.stored_filename}`;
    const upload = entriesByName.get(entryName);
    if (!upload) refuse(`Resume row ${row.id} has no archived encrypted file.`);
    if (referencedUploads.has(entryName)) refuse(`Upload ${entryName} is referenced twice.`);
    referencedUploads.add(entryName);

    let plaintext;
    try {
      plaintext = cryptoModule.decryptFile(keys, upload.data);
    } catch (err) {
      refuse(`Encrypted upload for resume ${row.id} fails authentication: ${err.message}`);
    }
    if (
      plaintext.length !== Number(row.file_size_bytes) ||
      upload.data.length !== Number(row.encrypted_size_bytes) ||
      !cryptoModule.macMatches(
        row.content_fingerprint,
        cryptoModule.contentFingerprint(keys, plaintext)
      ) ||
      !cryptoModule.macMatches(row.file_mac, upload.data.subarray(-32).toString('hex'))
    ) {
      refuse(`Encrypted upload metadata does not match resume row ${row.id}.`);
    }
  }

  const uploadEntries = archive.entries.filter((entry) =>
    entry.name.startsWith(backupFormat.UPLOADS_PREFIX)
  );
  if (
    uploadEntries.length !== info.uploadCount ||
    uploadEntries.length !== referencedUploads.size ||
    uploadEntries.some((entry) => !referencedUploads.has(entry.name))
  ) {
    refuse('Archive upload inventory and resume rows are not one-to-one.');
  }

  let previousHash = cryptoModule.AUDIT_GENESIS_HASH;
  let expectedSeq = 1;
  for (const row of objects.audit_log) {
    const seq = Number(row.seq);
    const parts = canonicalAuditParts(row);
    if (seq !== expectedSeq) refuse(`Audit sequence is not contiguous at ${row.seq}.`);
    if (!cryptoModule.macMatches(row.row_mac, cryptoModule.computeRowMac(keys, parts))) {
      refuse(`Audit row ${seq} fails its row MAC.`);
    }
    if (!cryptoModule.macMatches(row.prev_hash, previousHash)) {
      refuse(`Audit chain link is broken at row ${seq}.`);
    }
    const expectedHash = cryptoModule.auditEntryHash(keys, row.prev_hash, parts);
    if (!cryptoModule.macMatches(row.entry_hash, expectedHash)) {
      refuse(`Audit row ${seq} fails its chain hash.`);
    }
    previousHash = row.entry_hash;
    expectedSeq += 1;
  }

  if (objects.audit_chain_head.length !== 1) {
    refuse('Archive must contain exactly one database audit head row.');
  }
  const dbHead = objects.audit_chain_head[0];
  const actualSeq = objects.audit_log.length
    ? Number(objects.audit_log[objects.audit_log.length - 1].seq)
    : 0;
  const actualHash = objects.audit_log.length
    ? objects.audit_log[objects.audit_log.length - 1].entry_hash
    : cryptoModule.AUDIT_GENESIS_HASH;
  const genesis =
    actualSeq === 0 &&
    Number(dbHead.last_seq) === 0 &&
    dbHead.last_entry_hash === cryptoModule.AUDIT_GENESIS_HASH &&
    (dbHead.head_mac === '' || dbHead.head_mac === null);
  if (
    Number(dbHead.id) !== 1 ||
    Number(dbHead.last_seq) !== actualSeq ||
    !cryptoModule.macMatches(dbHead.last_entry_hash, actualHash) ||
    (!genesis &&
      !cryptoModule.macMatches(
        dbHead.head_mac,
        cryptoModule.signAuditHead(keys, Number(dbHead.last_seq), dbHead.last_entry_hash)
      ))
  ) {
    refuse('Database audit head does not match/sign the archived audit chain.');
  }

  const headEntry = entriesByName.get(backupFormat.HEAD_ENTRY) || null;
  const externalHead = parseArchivedHead(
    headEntry,
    info.auditHead,
    keys,
    objects.audit_log
  );
  if (
    externalHead &&
    (
      Number(dbHead.last_seq) !== externalHead.seq ||
      !cryptoModule.macMatches(dbHead.last_entry_hash, externalHead.entry_hash) ||
      !cryptoModule.macMatches(dbHead.head_mac, externalHead.head_mac)
    )
  ) {
    refuse('Database and external audit heads disagree inside the archive.');
  }

  return { objects, externalHead, headEntry, uploadEntries };
}

async function readLocalHead(audit) {
  try {
    return await audit.readHeadFile();
  } catch (err) {
    refuse(`Local audit head is unreadable: ${err.message}`);
  }
}

async function planFiles(validated, config) {
  const items = [];
  for (const entry of [...validated.uploadEntries, ...(validated.headEntry ? [validated.headEntry] : [])]) {
    const isHead = entry.name === backupFormat.HEAD_ENTRY;
    const filename = isHead
      ? path.basename(validated.headEntry.name)
      : entry.name.slice(backupFormat.UPLOADS_PREFIX.length);
    const targetPath = isHead
      ? path.join(config.projectRoot, 'logs', 'audit-head.json')
      : path.join(config.upload.dir, filename);
    const root = isHead
      ? path.resolve(config.projectRoot, 'logs')
      : path.resolve(config.upload.dir);
    const resolved = path.resolve(targetPath);
    if (resolved !== path.join(root, path.basename(resolved)) || !resolved.startsWith(root + path.sep)) {
      refuse(`Archive entry resolves outside its destination: ${entry.name}`);
    }

    const existing = await fsp.readFile(resolved).catch((err) => {
      if (err.code === 'ENOENT') return null;
      throw err;
    });
    const state = existing === null ? 'new' : existing.equals(entry.data) ? 'identical' : 'differs';
    items.push({
      name: entry.name,
      kind: isHead ? 'head' : 'upload',
      targetPath: resolved,
      data: entry.data,
      state,
      stagedPath: null,
    });
  }
  return items;
}

async function stageFiles(filePlan) {
  for (const item of filePlan) {
    if (item.state === 'identical') continue;
    await fsp.mkdir(path.dirname(item.targetPath), { recursive: true });
    item.stagedPath = path.join(
      path.dirname(item.targetPath),
      `.${path.basename(item.targetPath)}.${process.pid}.${cryptoModule.randomToken(8)}.restore`
    );
    const handle = await fsp.open(item.stagedPath, 'wx', 0o600);
    try {
      await handle.writeFile(item.data);
      await handle.sync();
    } finally {
      await handle.close();
    }
    const check = await fsp.readFile(item.stagedPath);
    if (!check.equals(item.data)) refuse(`Staging verification failed for ${item.name}.`);
  }
}

async function cleanupStages(filePlan) {
  for (const item of filePlan) {
    if (!item.stagedPath) continue;
    await fsp.unlink(item.stagedPath).catch((err) => {
      if (err.code !== 'ENOENT') console.error(`Warning: could not remove ${item.stagedPath}`);
    });
  }
}

async function publishOne(item) {
  if (item.state === 'identical') return 'identical';
  const rollbackPath = path.join(
    path.dirname(item.targetPath),
    `.${path.basename(item.targetPath)}.${process.pid}.${cryptoModule.randomToken(8)}.rollback`
  );
  let movedOld = false;
  try {
    try {
      await fsp.rename(item.targetPath, rollbackPath);
      movedOld = true;
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
    await fsp.rename(item.stagedPath, item.targetPath);
    item.stagedPath = null;
    if (movedOld) await fsp.unlink(rollbackPath);
    return movedOld ? 'replaced' : 'written';
  } catch (err) {
    if (movedOld) {
      await fsp.rename(rollbackPath, item.targetPath).catch(() => {});
    }
    throw err;
  }
}

function connectionOptions(config, credentials) {
  return {
    host: config.db.host,
    port: config.db.port,
    user: credentials.user,
    password: credentials.password,
    database: config.db.database,
    connectTimeout: 10_000,
    dateStrings: true,
    multipleStatements: false,
  };
}

async function currentCounts(config, credentials) {
  let connection;
  try {
    connection = await mysql.createConnection(connectionOptions(config, credentials));
    const counts = {};
    for (const table of TABLES) {
      const [[row]] = await connection.query(`SELECT COUNT(*) AS n FROM \`${table}\``);
      counts[table] = Number(row.n);
    }
    return { counts, error: null };
  } catch (error) {
    return { counts: null, error };
  } finally {
    if (connection) await connection.end().catch(() => {});
  }
}

async function assertSchema(connection, config) {
  const [rows] = await connection.execute(
    `SELECT TABLE_NAME AS table_name, COLUMN_NAME AS column_name
       FROM information_schema.COLUMNS
      WHERE TABLE_SCHEMA = ?
        AND TABLE_NAME IN (${TABLES.map(() => '?').join(',')})
      ORDER BY TABLE_NAME, ORDINAL_POSITION`,
    [config.db.database, ...TABLES]
  );
  const actual = Object.fromEntries(TABLES.map((table) => [table, []]));
  for (const row of rows) {
    if (actual[row.table_name]) actual[row.table_name].push(row.column_name);
  }
  for (const table of TABLES) {
    const expected = TABLE_COLUMNS[table];
    if (
      actual[table].length !== expected.length ||
      actual[table].some((column) => !expected.includes(column))
    ) {
      refuse(
        `Destination schema for ${table} does not match this application. ` +
          `Expected columns [${expected.join(', ')}], found ` +
          `[${actual[table].join(', ')}]. Run npm run db:setup before restoring.`
      );
    }
  }
}

async function insertRows(connection, table, rows) {
  const columns = TABLE_COLUMNS[table];
  const sql =
    `INSERT INTO \`${table}\` (` +
    columns.map((column) => `\`${column}\``).join(',') +
    `) VALUES (${columns.map(() => '?').join(',')})`;
  for (const row of rows) await connection.execute(sql, row);
}

async function restoreDatabase(config, admin, rows, expectedCounts) {
  const connection = await mysql.createConnection(connectionOptions(config, admin));
  let commitStarted = false;
  try {
    await assertSchema(connection, config);
    await connection.beginTransaction();
    await connection.query('SET FOREIGN_KEY_CHECKS = 0');
    for (const table of DELETE_ORDER) await connection.query(`DELETE FROM \`${table}\``);
    for (const table of INSERT_ORDER) await insertRows(connection, table, rows[table]);

    for (const table of TABLES) {
      const [[count]] = await connection.query(`SELECT COUNT(*) AS n FROM \`${table}\``);
      if (Number(count.n) !== expectedCounts[table]) {
        refuse(`Staged database row count for ${table} is wrong; rolling back.`);
      }
    }

    commitStarted = true;
    await connection.commit();
  } catch (err) {
    if (!commitStarted) await connection.rollback().catch(() => {});
    if (commitStarted && err && typeof err === 'object') {
      err.transactionCommitUncertain = true;
    }
    throw err;
  } finally {
    await connection.query('SET FOREIGN_KEY_CHECKS = 1').catch(() => {});
    await connection.end().catch(() => {});
  }
}

async function appPortIsListening(port) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Timed out checking application port ${port}.`));
    }, 800);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(true);
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      if (err.code === 'ECONNREFUSED') resolve(false);
      else reject(err);
    });
  });
}

function printInspection(archivePath, archive, info, validated, current, filePlan, options, config) {
  console.log('\nEncrypted backup verification');
  console.log(`  archive       ${archivePath}`);
  console.log(`  mode          ${options.apply ? 'APPLY (writes enabled)' : 'read-only'}`);
  console.log(`  envelope      ${archive.legacy ? 'CVBAK v1 (legacy decrypt support)' : 'CVBAK v2'}`);
  console.log(`  container     ${info.format}`);
  console.log(`  created       ${info.createdAt}`);
  console.log(`  source DB     ${info.sourceDatabase} at ${info.sourceHost}`);
  console.log(`  destination   ${config.db.database} at ${config.db.host}:${config.db.port}`);
  console.log(`  sealed size   ${bytes(archive.sealedBytes)}`);
  console.log(`  integrity     archive MAC, manifest, rows, audit chain/head and uploads VERIFIED`);
  console.log('\n  rows');
  for (const table of TABLES) {
    const present = current.error ? '?' : current.counts[table];
    console.log(`    ${table.padEnd(22)} ${String(present).padStart(5)} now -> ${info.rowCounts[table]} archived`);
  }
  console.log(
    `\n  uploads       ${validated.uploadEntries.length} authenticated file(s), ` +
      `${bytes(info.uploadBytes)}`
  );
  const states = { new: 0, identical: 0, differs: 0 };
  for (const item of filePlan.filter((entry) => entry.kind === 'upload')) states[item.state] += 1;
  console.log(
    `                ${states.new} new, ${states.identical} identical, ${states.differs} different`
  );
  console.log(
    `  audit head    ${
      validated.externalHead
        ? `signed seq ${validated.externalHead.seq}, matches DB chain`
        : 'genesis/no external head'
    }`
  );
  if (current.error) {
    console.log(`\n  note          current DB counts unavailable: ${current.error.code || current.error.message}`);
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    printHelp();
    return;
  }

  /* Lazy loads keep --help useful even on a recovery machine whose vault has not
   * been installed yet. */
  const config = require('../src/config');
  const audit = require('../src/audit');
  const keys = config.encryption.keys;
  if (!config.encryption.enabled || !keys) refuse('Encryption must be enabled to open a backup.');

  const backupDirectory = path.join(config.projectRoot, 'backups');
  const archivePath = await resolveArchive(options.file, backupDirectory);
  const archive = await openArchive(archivePath, keys);
  const info = manifestInfo(archive);

  const dumpEntry = archive.entries.find((entry) => entry.name === backupFormat.DUMP_ENTRY);
  if (!dumpEntry) refuse('Archive has no db/dump.sql entry.');
  const rows = parseDump(dumpEntry.data, info.rowCounts);
  const validated = validateArchiveRows(archive, info, rows, keys);

  const restricted = {
    user: config.db.user,
    password: config.db.password,
  };
  const current = await currentCounts(config, restricted);
  const localHead = await readLocalHead(audit);
  const filePlan = await planFiles(validated, config);
  printInspection(
    archivePath,
    archive,
    info,
    validated,
    current,
    filePlan,
    options,
    config
  );
  if (localHead) console.log(`  local head    seq ${localHead.seq}`);

  if (!options.apply) {
    console.log('\nNothing was written. Add --apply only after reviewing the inventory above.\n');
    return;
  }

  if (await appPortIsListening(config.port)) {
    refuse(
      `Something is listening on application port ${config.port}. Stop the web server ` +
        'before restoring so no request can race the database/file cutover.'
    );
  }

  const differing = filePlan.filter(
    (item) => item.kind === 'upload' && item.state === 'differs'
  );
  if (differing.length > 0 && !options.force) {
    refuse(
      `${differing.length} archived upload(s) differ from files already on disk. ` +
        'No database or file was changed. Re-run with --force only if replacement is intended.'
    );
  }

  if (info.rowCounts.audit_log > 0 && !validated.headEntry) {
    refuse('A non-empty audit log cannot be applied without its external signed head.');
  }

  const admin = loadAdminCredentials({ purpose: 'Applying an encrypted backup restore' });
  await stageFiles(filePlan);
  try {
    console.log('\nRestore apply');
    console.log('  staged        every non-identical file was written, fsynced and read back');
    await restoreDatabase(config, admin, rows, info.rowCounts);
    console.log('  database      four tables restored with prepared statements and committed');

    for (const item of filePlan.filter((entry) => entry.kind === 'upload')) {
      const action = await publishOne(item);
      console.log(`  upload        ${action.padEnd(10)} ${item.name}`);
    }

    const headItem = filePlan.find((entry) => entry.kind === 'head');
    if (headItem) {
      const action = await publishOne(headItem);
      console.log(`  audit head    ${action} (published last)`);
    } else if (info.rowCounts.audit_log === 0 && localHead) {
      /* An empty restored chain must not keep a signed checkpoint from the
       * pre-restore, longer chain. This exact file is already validated above. */
      await fsp.unlink(audit.HEAD_FILE);
      console.log('  audit head    removed for restored genesis chain');
    }

    const after = await currentCounts(config, admin);
    if (after.error) refuse(`Post-restore count check failed: ${after.error.message}`);
    for (const table of TABLES) {
      if (after.counts[table] !== info.rowCounts[table]) {
        refuse(`Post-restore ${table} count does not match the archive.`);
      }
    }
    const restoredHead = await audit.readHeadFile();
    if (
      validated.externalHead &&
      (
        !restoredHead ||
        restoredHead.seq !== validated.externalHead.seq ||
        !cryptoModule.macMatches(restoredHead.entry_hash, validated.externalHead.entry_hash) ||
        !cryptoModule.macMatches(restoredHead.head_mac, validated.externalHead.head_mac)
      )
    ) {
      refuse('Post-restore external audit head check failed.');
    }

    console.log('\nRESTORE VERIFIED');
    console.log('  Row counts and the signed external audit head match the authenticated archive.');
    console.log('  Run npm run audit:verify, then start the web server.\n');
  } catch (err) {
    if (err.transactionCommitUncertain) {
      console.error(
        '\nWARNING: the MySQL connection failed while COMMIT was in flight. ' +
          'The archive remains intact; do not start the app until a fresh dry-run ' +
          'and audit verification determine which state committed.'
      );
    } else {
      console.error(
        '\nRestore did not complete. The external audit head was not published unless ' +
          'all database and upload steps before it succeeded. Re-run from the same archive.'
      );
    }
    throw err;
  } finally {
    await cleanupStages(filePlan);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`\nRESTORE STOPPED: ${err.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  parseArgs,
  splitSqlStatements,
  parseDump,
  unpackLegacy,
  validateArchiveRows,
  openArchive,
  main,
};
