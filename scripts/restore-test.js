#!/usr/bin/env node
/**
 * Non-destructive regression tests for scripts/db-restore.js.
 *
 * The suite deliberately does not load src/config.js, connect to MySQL, read
 * .env/.env.admin, or write any file. Archive and SQL inputs are synthetic
 * in-memory Buffers. Requiring db-restore.js is safe because its operational
 * main() is guarded by require.main === module and config/audit are lazy loads.
 */

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const zlib = require('node:zlib');

const cryptoModule = require('../src/crypto');

const RESTORE_PATH = require.resolve('./db-restore');
const CONFIG_PATH = require.resolve('../src/config');
const RESTORE_SOURCE = fs.readFileSync(RESTORE_PATH, 'utf8');

const TABLES = Object.freeze([
  'candidates',
  'resumes',
  'audit_log',
  'audit_chain_head',
]);

function counts(overrides = {}) {
  return {
    candidates: 0,
    resumes: 0,
    audit_log: 0,
    audit_chain_head: 0,
    ...overrides,
  };
}

function loadRestoreWithoutConfig() {
  const configWasLoaded = Boolean(require.cache[CONFIG_PATH]);
  const environmentBefore = { ...process.env };
  const exitCodeBefore = process.exitCode;

  delete require.cache[RESTORE_PATH];
  const restore = require(RESTORE_PATH);

  assert.deepEqual(
    { ...process.env },
    environmentBefore,
    'importing db-restore.js changed the process environment'
  );
  assert.equal(
    process.exitCode,
    exitCodeBefore,
    'importing db-restore.js changed process.exitCode'
  );
  if (!configWasLoaded) {
    assert.equal(
      require.cache[CONFIG_PATH],
      undefined,
      'importing db-restore.js eagerly loaded src/config.js'
    );
  }
  return restore;
}

function expectRestoreError(fn, pattern) {
  assert.throws(fn, (err) => {
    assert.equal(err && err.code, 'ERR_CVBAK_RESTORE');
    assert.match(String(err && err.message), pattern);
    return true;
  });
}

async function expectRestoreRejection(fn, pattern) {
  await assert.rejects(fn, (err) => {
    assert.equal(err && err.code, 'ERR_CVBAK_RESTORE');
    assert.match(String(err && err.message), pattern);
    return true;
  });
}

function frame(value) {
  const payload = Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf8');
  const header = Buffer.alloc(4);
  header.writeUInt32BE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

function packLegacyInner(manifest, payloads) {
  return Buffer.concat([
    frame(Buffer.from(JSON.stringify(manifest), 'utf8')),
    ...payloads.map(frame),
  ]);
}

function legacyManifest(entries, overrides = {}) {
  const uploadEntries = entries.filter((entry) => entry.name.startsWith('uploads/'));
  const headEntry = entries.find((entry) => entry.name === 'logs/audit-head.json');
  return {
    format: 'cvbak-container/1',
    created_at: '2030-01-01T00:00:00.000Z',
    app: { name: 'synthetic-restore-test', version: '0' },
    db: {
      name: 'synthetic_cv',
      host: '127.0.0.1',
      port: 3306,
    },
    dump: {
      method: 'generated in Node',
      row_counts: counts(),
    },
    uploads: {
      dir: 'uploads',
      count: uploadEntries.length,
      bytes: uploadEntries.reduce((sum, entry) => sum + entry.bytes, 0),
      not_encrypted: 0,
    },
    audit_head: {
      included: Boolean(headEntry),
      ...(headEntry ? { seq: 0 } : {}),
    },
    entry_count: entries.length,
    entries: entries.map((entry) => ({ ...entry })),
    ...overrides,
  };
}

function validLegacyFixture() {
  const dump = Buffer.from('-- synthetic, authenticated dump\n', 'utf8');
  const entries = [{ name: 'db/dump.sql', bytes: dump.length }];
  const manifest = legacyManifest(entries);
  return {
    dump,
    entries,
    manifest,
    inner: packLegacyInner(manifest, [dump]),
  };
}

function sealLegacyV1(keys, inner) {
  const compressed = zlib.gzipSync(inner);
  const iv = Buffer.alloc(cryptoModule.IV_BYTES, 0x5a);
  const cipher = crypto.createCipheriv(
    cryptoModule.CIPHER_ALGORITHM,
    keys.backup,
    iv
  );
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const body = Buffer.concat([
    cryptoModule.BACKUP_MAGIC_V1,
    iv,
    ciphertext,
  ]);
  const mac = crypto.createHmac('sha256', keys.mac).update(body).digest();
  return Buffer.concat([body, mac]);
}

async function withSyntheticArchive(sealed, action) {
  const originalReadFile = fsp.readFile;
  fsp.readFile = async () => Buffer.from(sealed);
  try {
    return await action();
  } finally {
    fsp.readFile = originalReadFile;
  }
}

const CANDIDATE_COLUMNS = Object.freeze([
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
]);

function candidateTuple(id, label) {
  return (
    `(${id},X'0102',0x0304,'last''-${label}','last-iv-${label}',` +
    `'email-ct-${label}','email-iv-${label}',` +
    `'index-${label}','mac-${label}','created;${label}','updated-${label}')`
  );
}

function candidateCreateTable() {
  const definitions = CANDIDATE_COLUMNS.map(
    (column) => `  \`${column}\` BLOB`
  );
  definitions.push('  PRIMARY KEY (`id`)');
  return (
    'CREATE TABLE `candidates` (\n' +
    definitions.join(',\n') +
    '\n) ENGINE=InnoDB;'
  );
}

function validChainInsert(suffix = '') {
  return (
    'INSERT INTO `audit_chain_head` ' +
    '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) VALUES ' +
    `(1,7,'entry-hash','head-mac','2030-01-01 00:00:00')${suffix};`
  );
}

async function main() {
  const results = { passed: 0, failed: 0 };
  let restore;

  async function test(description, action) {
    try {
      await action();
      results.passed += 1;
      console.log(`PASS  ${description}`);
    } catch (err) {
      results.failed += 1;
      console.error(`FAIL  ${description}: ${String(err && err.message)}`);
    }
  }

  await test('module import is inert and leaves config lazy', () => {
    restore = loadRestoreWithoutConfig();
    assert.equal(typeof restore.parseArgs, 'function');
    assert.equal(typeof restore.parseDump, 'function');
    assert.equal(typeof restore.unpackLegacy, 'function');
    assert.equal(typeof restore.openArchive, 'function');
  });

  if (!restore) {
    throw new Error('db-restore.js could not be imported safely; remaining tests cannot run');
  }

  await test('argument parser returns secure read-only defaults', () => {
    assert.deepEqual(restore.parseArgs([]), {
      file: null,
      apply: false,
      force: false,
      help: false,
    });
  });

  await test('argument parser accepts documented forms in any order', () => {
    assert.deepEqual(
      restore.parseArgs([
        '--force',
        '--file',
        'synthetic.cvbak',
        '--apply',
      ]),
      {
        file: 'synthetic.cvbak',
        apply: true,
        force: true,
        help: false,
      }
    );
    assert.deepEqual(restore.parseArgs(['--file=other.cvbak']), {
      file: 'other.cvbak',
      apply: false,
      force: false,
      help: false,
    });
    assert.deepEqual(restore.parseArgs(['-h']), {
      file: null,
      apply: false,
      force: false,
      help: true,
    });
  });

  await test('argument parser rejects unknown and positional arguments', () => {
    expectRestoreError(() => restore.parseArgs(['--unknown']), /Unknown option/);
    expectRestoreError(() => restore.parseArgs(['synthetic.cvbak']), /Unknown option/);
    expectRestoreError(() => restore.parseArgs(['--apply=false']), /Unknown option/);
  });

  await test('argument parser rejects missing or empty file values', () => {
    expectRestoreError(() => restore.parseArgs(['--file']), /requires a path/);
    expectRestoreError(
      () => restore.parseArgs(['--file', '--apply']),
      /requires a path/
    );
    expectRestoreError(() => restore.parseArgs(['--file=']), /requires a path/);
  });

  await test('argument parser rejects duplicate single-use options', () => {
    expectRestoreError(
      () => restore.parseArgs(['--file=a.cvbak', '--file=b.cvbak']),
      /duplicate|more than once/i
    );
    expectRestoreError(
      () => restore.parseArgs(['--apply', '--apply']),
      /duplicate|more than once/i
    );
    expectRestoreError(
      () => restore.parseArgs(['--apply', '--force', '--force']),
      /duplicate|more than once/i
    );
  });

  await test('--force is rejected unless --apply is also explicit', () => {
    expectRestoreError(
      () => restore.parseArgs(['--force']),
      /requires.*--apply|--apply.*required|only together with --apply/i
    );
    assert.equal(
      restore.parseArgs(['--force', '--apply']).force,
      true,
      'valid --apply --force combination was rejected'
    );
  });

  await test('mysqldump multi-row INSERTs parse without splitting quoted semicolons', () => {
    const sql = [
      '-- normal mysqldump preamble',
      'SET NAMES utf8mb4;',
      candidateCreateTable(),
      `INSERT INTO \`candidates\` VALUES ${candidateTuple(1, 'one')},${candidateTuple(
        2,
        'two'
      )};`,
      'SET FOREIGN_KEY_CHECKS = 1;',
    ].join('\n');
    const parsed = restore.parseDump(
      Buffer.from(sql, 'utf8'),
      counts({ candidates: 2 })
    );

    assert.equal(parsed.candidates.length, 2);
    assert.equal(parsed.candidates[0][0], 1);
    assert.ok(parsed.candidates[0][1].equals(Buffer.from('0102', 'hex')));
    assert.ok(parsed.candidates[0][2].equals(Buffer.from('0304', 'hex')));
    assert.equal(parsed.candidates[0][3], "last'-one");
    assert.equal(parsed.candidates[0][9], 'created;one');
    assert.equal(parsed.candidates[1][0], 2);
  });

  await test('Node-style explicit columns parse and map back to canonical order', () => {
    const reversedColumns = [...CANDIDATE_COLUMNS].reverse();
    const canonical = [
      9,
      'first-ct',
      'first-iv',
      'last-ct',
      'last-iv',
      'email-ct',
      'email-iv',
      'blind-index',
      'row-mac',
      'created-node',
      'updated-node',
    ];
    const byName = Object.fromEntries(
      CANDIDATE_COLUMNS.map((column, index) => [column, canonical[index]])
    );
    const values = reversedColumns
      .map((column) =>
        typeof byName[column] === 'number'
          ? String(byName[column])
          : `'${byName[column]}'`
      )
      .join(',');
    const sql =
      'INSERT INTO `candidates` (' +
      reversedColumns.map((column) => `\`${column}\``).join(',') +
      `) VALUES (${values});`;

    const parsed = restore.parseDump(
      Buffer.from(sql, 'utf8'),
      counts({ candidates: 1 })
    );
    assert.deepEqual(parsed.candidates[0], canonical);
  });

  await test('literal parser accepts NULL, binary hex, and unsafe-size integers as data', () => {
    const unsafeInteger = '9007199254740993';
    const sql =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      `VALUES (1,${unsafeInteger},NULL,X'00ff',"quoted");`;
    const parsed = restore.parseDump(
      Buffer.from(sql, 'utf8'),
      counts({ audit_chain_head: 1 })
    );
    assert.equal(parsed.audit_chain_head[0][0], 1);
    assert.equal(parsed.audit_chain_head[0][1], unsafeInteger);
    assert.equal(parsed.audit_chain_head[0][2], null);
    assert.ok(parsed.audit_chain_head[0][3].equals(Buffer.from('00ff', 'hex')));
    assert.equal(parsed.audit_chain_head[0][4], 'quoted');
  });

  await test('parser rejects SQL expressions and INSERT subqueries', () => {
    const expression =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      "VALUES (1,NOW(),'hash','mac','date');";
    const arithmetic =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      "VALUES (1,1+1,'hash','mac','date');";
    const subquery =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      "SELECT 1,1,'hash','mac','date';";
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(expression, 'utf8'),
          counts({ audit_chain_head: 1 })
        ),
      /Only literal INSERT values/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(arithmetic, 'utf8'),
          counts({ audit_chain_head: 1 })
        ),
      /Missing comma|too many\/few/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(subquery, 'utf8'),
          counts({ audit_chain_head: 1 })
        ),
      /Only INSERT \.\.\. VALUES/
    );
  });

  await test('parser rejects INSERTs into unknown or qualified tables', () => {
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from('INSERT INTO `secrets` VALUES (1);', 'utf8'),
          counts()
        ),
      /unknown table/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(
            'INSERT INTO `other_db`.`audit_chain_head` VALUES ' +
              "(1,1,'hash','mac','date');",
            'utf8'
          ),
          counts()
        ),
      /Unsupported INSERT syntax|could not be assigned/
    );
  });

  await test('parser enforces the exact application column set', () => {
    const missing =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`) ' +
      "VALUES (1,1,'hash','mac');";
    const duplicate =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`id`) ' +
      "VALUES (1,1,'hash','mac',2);";
    const unknown =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`danger`) ' +
      "VALUES (1,1,'hash','mac','date');";
    for (const sql of [missing, duplicate, unknown]) {
      expectRestoreError(
        () =>
          restore.parseDump(
            Buffer.from(sql, 'utf8'),
            counts({ audit_chain_head: 1 })
          ),
        /column set.*does not match/
      );
    }
  });

  await test('parser rejects extra and missing rows against authenticated counts', () => {
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(validChainInsert(), 'utf8'),
          counts({ audit_chain_head: 0 })
        ),
      /more audit_chain_head rows/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(validChainInsert(), 'utf8'),
          counts({ audit_chain_head: 2 })
        ),
      /contains 1 audit_chain_head rows.*requires 2/
    );
  });

  await test('parser rejects rows with too many or too few literal values', () => {
    const tooMany =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      "VALUES (1,1,'hash','mac','date','extra');";
    const tooFew =
      'INSERT INTO `audit_chain_head` ' +
      '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
      "VALUES (1,1,'hash','mac');";
    for (const sql of [tooMany, tooFew]) {
      expectRestoreError(
        () =>
          restore.parseDump(
            Buffer.from(sql, 'utf8'),
            counts({ audit_chain_head: 1 })
          ),
        /too many\/few|Missing comma/
      );
    }
  });

  await test('parser rejects malformed UTF-8, quotes, comments, and hex', () => {
    expectRestoreError(
      () => restore.parseDump(Buffer.from([0xc3, 0x28]), counts()),
      /not valid UTF-8/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(
            "INSERT INTO `audit_chain_head` VALUES (1,1,'unterminated",
            'utf8'
          ),
          counts({ audit_chain_head: 1 })
        ),
      /unterminated single/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from('/* unterminated block comment', 'utf8'),
          counts()
        ),
      /unterminated block-comment/
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(
            'INSERT INTO `audit_chain_head` ' +
              '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
              "VALUES (1,1,'hash',X'abc','date');",
            'utf8'
          ),
          counts({ audit_chain_head: 1 })
        ),
      /Odd-length X-hex/
    );
  });

  await test('parser rejects an empty VALUES clause', () => {
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(
            'INSERT INTO `audit_chain_head` ' +
              '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) VALUES;',
            'utf8'
          ),
          counts()
      ),
      /VALUES|row|tuple|empty/i
    );
  });

  await test('parser rejects a trailing row comma', () => {
    expectRestoreError(
      () =>
        restore.parseDump(
          Buffer.from(validChainInsert(','), 'utf8'),
          counts({ audit_chain_head: 1 })
        ),
      /trailing|VALUES|parenthesised|row/i
    );
  });

  await test('valid v1 inner container has one strict dump entry', () => {
    const fixture = validLegacyFixture();
    const opened = restore.unpackLegacy(fixture.inner);
    assert.equal(opened.legacy, true);
    assert.equal(opened.entries.length, 1);
    assert.equal(opened.entries[0].name, 'db/dump.sql');
    assert.ok(opened.entries[0].data.equals(fixture.dump));
  });

  await test('v1 reader rejects invalid format, JSON, and UTF-8 manifests', () => {
    const fixture = validLegacyFixture();
    const wrongFormat = structuredClone(fixture.manifest);
    wrongFormat.format = 'cvbak-container/999';
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(wrongFormat, [fixture.dump])),
      /Unsupported legacy/
    );
    expectRestoreError(
      () => restore.unpackLegacy(frame(Buffer.from('{', 'utf8'))),
      /not valid UTF-8 JSON/
    );
    expectRestoreError(
      () => restore.unpackLegacy(frame(Buffer.from([0xc3, 0x28]))),
      /not valid UTF-8 JSON/
    );
  });

  await test('v1 reader rejects truncated frames and stray bytes', () => {
    const fixture = validLegacyFixture();
    expectRestoreError(
      () => restore.unpackLegacy(fixture.inner.subarray(0, fixture.inner.length - 1)),
      /truncated frame/
    );
    expectRestoreError(
      () => restore.unpackLegacy(Buffer.concat([fixture.inner, Buffer.from([0])])),
      /truncated frame header/
    );
  });

  await test('v1 reader rejects payload-size and frame-count tampering', () => {
    const fixture = validLegacyFixture();
    const wrongBytes = structuredClone(fixture.manifest);
    wrongBytes.entries[0].bytes += 1;
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(wrongBytes, [fixture.dump])),
      /entry 0 is invalid/
    );

    const wrongCount = structuredClone(fixture.manifest);
    wrongCount.entry_count += 1;
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(wrongCount, [fixture.dump])),
      /entry count disagrees/
    );

    expectRestoreError(
      () =>
        restore.unpackLegacy(
          Buffer.concat([fixture.inner, frame(Buffer.from('extra', 'utf8'))])
        ),
      /entry count disagrees/
    );
  });

  await test('v1 reader rejects duplicate, unknown, and unsafe entry names', () => {
    const fixture = validLegacyFixture();

    const duplicateEntries = [
      { name: 'db/dump.sql', bytes: fixture.dump.length },
      { name: 'db/dump.sql', bytes: fixture.dump.length },
    ];
    expectRestoreError(
      () =>
        restore.unpackLegacy(
          packLegacyInner(
            legacyManifest(duplicateEntries),
            [fixture.dump, fixture.dump]
          )
        ),
      /Duplicate legacy entry/
    );

    for (const name of ['notes.txt', 'uploads/../outside.cv']) {
      const payload = Buffer.from('synthetic', 'utf8');
      const entries = [
        { name: 'db/dump.sql', bytes: fixture.dump.length },
        {
          name,
          bytes: payload.length,
          ...(name.startsWith('uploads/') ? { encrypted: true } : {}),
        },
      ];
      expectRestoreError(
        () =>
          restore.unpackLegacy(
            packLegacyInner(
              legacyManifest(entries),
              [fixture.dump, payload]
            )
          ),
        /Unknown legacy|entry 1 is invalid/
      );
    }
  });

  await test('v1 reader requires exactly one dump and at most one audit head', () => {
    const noDump = legacyManifest([]);
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(noDump, [])),
      /dump\/head inventory/
    );

    const fixture = validLegacyFixture();
    const head = Buffer.from('{}', 'utf8');
    const entries = [
      { name: 'db/dump.sql', bytes: fixture.dump.length },
      { name: 'logs/audit-head.json', bytes: head.length },
      { name: 'logs/audit-head.json', bytes: head.length },
    ];
    expectRestoreError(
      () =>
        restore.unpackLegacy(
          packLegacyInner(
            legacyManifest(entries),
            [fixture.dump, head, head]
          )
        ),
      /Duplicate legacy entry|dump\/head inventory/
    );
  });

  await test('v1 reader enforces exact non-negative table counts', () => {
    const fixture = validLegacyFixture();
    const extraTable = structuredClone(fixture.manifest);
    extraTable.dump.row_counts.unexpected = 0;
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(extraTable, [fixture.dump])),
      /count exactly these tables/
    );

    const negative = structuredClone(fixture.manifest);
    negative.dump.row_counts.candidates = -1;
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(negative, [fixture.dump])),
      /Invalid row count/
    );
  });

  await test('v1 reader rejects plaintext uploads and inventory mismatches', () => {
    const fixture = validLegacyFixture();
    const upload = Buffer.from('synthetic encrypted upload bytes', 'utf8');
    const plainEntries = [
      { name: 'db/dump.sql', bytes: fixture.dump.length },
      { name: 'uploads/item.cv', bytes: upload.length, encrypted: false },
    ];
    expectRestoreError(
      () =>
        restore.unpackLegacy(
          packLegacyInner(
            legacyManifest(plainEntries),
            [fixture.dump, upload]
          )
        ),
      /non-encrypted legacy upload/
    );

    const encryptedEntries = [
      { name: 'db/dump.sql', bytes: fixture.dump.length },
      { name: 'uploads/item.cv', bytes: upload.length, encrypted: true },
    ];
    const wrongInventory = legacyManifest(encryptedEntries);
    wrongInventory.uploads.bytes += 1;
    expectRestoreError(
      () =>
        restore.unpackLegacy(
          packLegacyInner(wrongInventory, [fixture.dump, upload])
        ),
      /disagree.*manifest inventory/
    );
  });

  await test('v1 reader enforces audit-head inclusion inventory', () => {
    const fixture = validLegacyFixture();
    const bad = structuredClone(fixture.manifest);
    bad.audit_head.included = true;
    expectRestoreError(
      () => restore.unpackLegacy(packLegacyInner(bad, [fixture.dump])),
      /disagree.*manifest inventory/
    );
  });

  await test('v1 encrypted envelope opens entirely in memory', async () => {
    const fixture = validLegacyFixture();
    const keys = cryptoModule.createKeyRing('11'.repeat(32));
    const sealed = sealLegacyV1(keys, fixture.inner);
    const opened = await withSyntheticArchive(sealed, () =>
      restore.openArchive('synthetic-never-read.cvbak', keys)
    );
    assert.equal(opened.legacy, true);
    assert.equal(opened.entries.length, 1);
    assert.ok(opened.entries[0].data.equals(fixture.dump));
  });

  await test('v1 encrypted envelope rejects authenticated-byte tampering', async () => {
    const fixture = validLegacyFixture();
    const keys = cryptoModule.createKeyRing('22'.repeat(32));
    const sealed = sealLegacyV1(keys, fixture.inner);
    const tampered = Buffer.from(sealed);
    tampered[tampered.length - 1] ^= 0x01;
    await withSyntheticArchive(tampered, () =>
      expectRestoreRejection(
        () => restore.openArchive('synthetic-never-read.cvbak', keys),
        /authentication failed/
      )
    );
  });

  await test('structurally tampered v1 dump is rejected before restoration', () => {
    const maliciousDump = Buffer.from(
      'INSERT INTO `audit_chain_head` ' +
        '(`id`,`last_seq`,`last_entry_hash`,`head_mac`,`updated_at`) ' +
        "VALUES (1,NOW(),'hash','mac','date');",
      'utf8'
    );
    const entries = [{ name: 'db/dump.sql', bytes: maliciousDump.length }];
    const manifest = legacyManifest(entries);
    manifest.dump.row_counts.audit_chain_head = 1;
    const opened = restore.unpackLegacy(
      packLegacyInner(manifest, [maliciousDump])
    );
    expectRestoreError(
      () =>
        restore.parseDump(
          opened.entries[0].data,
          opened.manifest.dump.row_counts
        ),
      /Only literal INSERT values/
    );
  });

  await test('restore source never sends authenticated dump bytes to MySQL', () => {
    const dumpDataUses = RESTORE_SOURCE.match(/\bdumpEntry\.data\b/g) || [];
    assert.equal(
      dumpDataUses.length,
      1,
      'dumpEntry.data must have exactly one consumer: parseDump()'
    );
    assert.match(
      RESTORE_SOURCE,
      /parseDump\s*\(\s*dumpEntry\.data\s*,/,
      'dump bytes are not routed through the literal parser'
    );
    assert.doesNotMatch(
      RESTORE_SOURCE,
      /\.(?:query|execute)\s*\(\s*dumpEntry\.data\b/,
      'raw dump bytes are sent to the database client'
    );

    const parseStart = RESTORE_SOURCE.indexOf('function parseDump(');
    const parseEnd = RESTORE_SOURCE.indexOf('\nfunction rowObject(', parseStart);
    assert.ok(parseStart >= 0 && parseEnd > parseStart, 'parseDump source boundary missing');
    assert.doesNotMatch(
      RESTORE_SOURCE.slice(parseStart, parseEnd),
      /\.(?:query|execute)\s*\(/,
      'the dump parser itself can execute SQL'
    );

    assert.match(
      RESTORE_SOURCE,
      /for\s*\(\s*const row of rows\s*\)\s*await connection\.execute\s*\(\s*sql\s*,\s*row\s*\)/,
      'restored rows are not inserted one-by-one with bound parameters'
    );
    assert.match(
      RESTORE_SOURCE,
      /columns\.map\s*\(\s*\(\)\s*=>\s*['"]\?['"]\s*\)/,
      'prepared INSERT placeholder construction is missing'
    );
  });

  await test('restore database connection explicitly disables multiple statements', () => {
    assert.match(
      RESTORE_SOURCE,
      /\bmultipleStatements\s*:\s*false\b/,
      'multipleStatements: false is missing'
    );
    assert.doesNotMatch(
      RESTORE_SOURCE,
      /\bmultipleStatements\s*:\s*true\b/,
      'a database connection enables multiple statements'
    );
  });

  const total = results.passed + results.failed;
  console.log(
    `restore-test: ${results.passed}/${total} checks passed; ` +
      'no DB, environment, or filesystem writes'
  );
  if (results.failed > 0) process.exitCode = 1;
  return Object.freeze({ ...results, total });
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`restore-test: fatal test harness failure: ${String(err && err.message)}`);
    process.exitCode = 1;
  });
}

module.exports = { main };
