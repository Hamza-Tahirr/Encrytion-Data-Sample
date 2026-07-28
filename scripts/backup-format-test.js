'use strict';

const assert = require('node:assert/strict');
const format = require('./lib/backup-format');

function manifestFor(entries) {
  const uploadEntries = entries.filter((entry) =>
    entry.name.startsWith(format.UPLOADS_PREFIX)
  );
  return {
    format: format.CONTAINER_FORMAT,
    created_at: '2026-07-28T00:00:00.000Z',
    app: { name: 'cv-collector', version: 'test' },
    db: { name: 'cv_collector', host: '127.0.0.1', port: 3307 },
    dump: {
      method: 'generated in Node',
      includes_routines: false,
      includes_triggers: false,
      tables: [...format.TABLES],
      row_counts: {
        candidates: 0,
        resumes: 0,
        audit_log: 0,
        audit_chain_head: 1,
      },
    },
    uploads: {
      dir: 'uploads',
      count: uploadEntries.length,
      bytes: uploadEntries.reduce((sum, entry) => sum + entry.bytes.length, 0),
      not_encrypted: 0,
    },
    audit_head: {
      included: entries.some((entry) => entry.name === format.HEAD_ENTRY),
      ...(entries.some((entry) => entry.name === format.HEAD_ENTRY) ? { seq: 0 } : {}),
    },
    entry_count: entries.length,
    entries: entries.map((entry) => ({
      name: entry.name,
      bytes: entry.bytes.length,
      ...(entry.name.startsWith(format.UPLOADS_PREFIX) ? { encrypted: true } : {}),
    })),
  };
}

function expectFormatError(fn, pattern) {
  assert.throws(fn, (err) => {
    assert.equal(err.code, 'ERR_CVBAK_FORMAT');
    assert.match(err.message, pattern);
    return true;
  });
}

const binary = Buffer.from([0x00, 0xff, 0x80, 0x0a, 0x3b, 0x00]);
const entries = [
  { name: format.DUMP_ENTRY, bytes: Buffer.from('SET NAMES utf8mb4;\n', 'utf8') },
  { name: `${format.UPLOADS_PREFIX}one.cv`, bytes: binary },
];
const manifest = manifestFor(entries);
const packed = format.packContainer(manifest, entries);
const opened = format.unpackContainer(packed);

assert.deepEqual(opened.manifest, manifest);
assert.equal(opened.entries.length, entries.length);
assert.ok(opened.entries[1].data.equals(binary), 'binary payload changed during round trip');

{
  const bad = structuredClone(manifest);
  bad.format = 'cvbak-container/999';
  expectFormatError(() => format.packContainer(bad, entries), /unsupported manifest format/);
}

{
  const bad = structuredClone(manifest);
  bad.entries[1].name = 'uploads/../../src/server.js';
  expectFormatError(() => format.validateManifest(bad), /unsafe or missing name/);
}

{
  const bad = structuredClone(manifest);
  bad.entries.push({ ...bad.entries[0] });
  bad.entry_count += 1;
  expectFormatError(() => format.validateManifest(bad), /duplicate archive entry/);
}

{
  const bad = structuredClone(manifest);
  bad.entries[1].bytes += 1;
  bad.uploads.bytes += 1;
  expectFormatError(
    () => format.packContainer(bad, entries),
    /but the manifest declares/
  );
}

{
  const truncated = packed.subarray(0, packed.length - 1);
  expectFormatError(() => format.unpackContainer(truncated), /only .* remain/);
}

console.log('backup-format: all codec/schema checks passed');
