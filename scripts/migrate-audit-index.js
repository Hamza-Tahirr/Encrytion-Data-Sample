#!/usr/bin/env node
/**
 * Migrate legacy audit actor indexes to the audit-only HKDF sub-key.
 *
 * The actor index is covered by both the row MAC and chain hash, so changing it
 * requires a controlled full re-chain plus replacement of both signed heads.
 * Default mode verifies and plans only; --apply performs the migration.
 */

'use strict';

const fsp = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const cryptoModule = require('../src/crypto');
const audit = require('../src/audit');
const db = require('../src/db');
const { loadAdminCredentials } = require('./lib/admin-db');

const keys = config.encryption.keys;

function parseArgs(argv) {
  const options = { apply: false, help: false };
  for (const arg of argv) {
    if (arg === '--apply') options.apply = true;
    else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`Unknown option "${arg}".`);
  }
  return options;
}

function help() {
  console.log(`
Migrate audit actor indexes to their purpose-specific key

  npm run audit:migrate-index
      Verify the current chain and report how many legacy rows need migration.

  npm run audit:migrate-index -- --apply
      Re-index those actors, recompute every affected row/chain hash, update the
      database head, then atomically publish a matching external signed head.

Stop the web server first and take/verify an encrypted .cvbak backup.
`);
}

function rowForCanonical(source, actorBlindIndex) {
  return {
    seq: Number(source.seq),
    occurredAt: String(source.occurred_at),
    eventType: source.event_type,
    outcome: source.outcome,
    actorCt: source.actor_ct,
    actorIv: source.actor_iv,
    actorBlindIndex,
    sessionId: source.session_id,
    ipCt: source.ip_ct,
    ipIv: source.ip_iv,
    userAgentCt: source.user_agent_ct,
    userAgentIv: source.user_agent_iv,
    detailCt: source.detail_ct,
    detailIv: source.detail_iv,
  };
}

function validHex(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

async function readSnapshot(connection, lock = false) {
  const [rows] = await connection.query(
    `SELECT seq, occurred_at, event_type, outcome,
            actor_ct, actor_iv, actor_blind_index, session_id,
            ip_ct, ip_iv, user_agent_ct, user_agent_iv,
            detail_ct, detail_iv, row_mac, prev_hash, entry_hash
       FROM audit_log
      ORDER BY seq ASC${lock ? ' FOR UPDATE' : ''}`
  );
  const [[head]] = await connection.query(
    `SELECT last_seq, last_entry_hash, head_mac
       FROM audit_chain_head
      WHERE id = 1${lock ? ' FOR UPDATE' : ''}`
  );
  if (!head) throw new Error('audit_chain_head row id=1 is missing.');
  return { rows, head };
}

function buildMigration(snapshot) {
  const rebuilt = [];
  let oldPrevious = cryptoModule.AUDIT_GENESIS_HASH;
  let newPrevious = cryptoModule.AUDIT_GENESIS_HASH;
  let expectedSeq = 1;
  let legacyActors = 0;

  for (const source of snapshot.rows) {
    const seq = Number(source.seq);
    if (!Number.isSafeInteger(seq) || seq !== expectedSeq) {
      throw new Error(`Audit sequence is not contiguous at ${source.seq}.`);
    }

    const oldCanonical = rowForCanonical(source, source.actor_blind_index);
    const oldParts = audit.canonicalParts(oldCanonical);
    if (!cryptoModule.macMatches(source.row_mac, cryptoModule.computeRowMac(keys, oldParts))) {
      throw new Error(`Audit row ${seq} fails its existing row MAC.`);
    }
    if (!cryptoModule.macMatches(source.prev_hash, oldPrevious)) {
      throw new Error(`Audit row ${seq} has a broken existing chain link.`);
    }
    if (
      !cryptoModule.macMatches(
        source.entry_hash,
        cryptoModule.auditEntryHash(keys, source.prev_hash, oldParts)
      )
    ) {
      throw new Error(`Audit row ${seq} fails its existing chain hash.`);
    }

    let targetIndex = null;
    if (source.actor_ct !== null) {
      const actor = cryptoModule.decryptField(keys, source.actor_ct, source.actor_iv);
      const legacyIndex = cryptoModule.blindIndex(keys, actor);
      targetIndex = cryptoModule.auditActorBlindIndex(keys, actor);
      if (cryptoModule.macMatches(source.actor_blind_index, legacyIndex)) {
        legacyActors += 1;
      } else if (!cryptoModule.macMatches(source.actor_blind_index, targetIndex)) {
        throw new Error(
          `Audit row ${seq} actor index matches neither the legacy nor audit-only key.`
        );
      }
    } else if (source.actor_blind_index !== null) {
      throw new Error(`Audit row ${seq} has an actor index without encrypted actor data.`);
    }

    const nextCanonical = rowForCanonical(source, targetIndex);
    const nextParts = audit.canonicalParts(nextCanonical);
    const rowMac = cryptoModule.computeRowMac(keys, nextParts);
    const entryHash = cryptoModule.auditEntryHash(keys, newPrevious, nextParts);
    rebuilt.push({
      seq,
      actorBlindIndex: targetIndex,
      rowMac,
      prevHash: newPrevious,
      entryHash,
      previousStoredHash: source.entry_hash,
    });

    oldPrevious = source.entry_hash;
    newPrevious = entryHash;
    expectedSeq += 1;
  }

  const actualSeq = rebuilt.length ? rebuilt[rebuilt.length - 1].seq : 0;
  const oldActualHash = snapshot.rows.length
    ? snapshot.rows[snapshot.rows.length - 1].entry_hash
    : cryptoModule.AUDIT_GENESIS_HASH;
  const newActualHash = rebuilt.length
    ? rebuilt[rebuilt.length - 1].entryHash
    : cryptoModule.AUDIT_GENESIS_HASH;
  const isGenesis =
    actualSeq === 0 &&
    Number(snapshot.head.last_seq) === 0 &&
    snapshot.head.last_entry_hash === cryptoModule.AUDIT_GENESIS_HASH &&
    (snapshot.head.head_mac === '' || snapshot.head.head_mac === null);
  if (
    Number(snapshot.head.last_seq) !== actualSeq ||
    !cryptoModule.macMatches(snapshot.head.last_entry_hash, oldActualHash) ||
    (!isGenesis &&
      !cryptoModule.macMatches(
        snapshot.head.head_mac,
        cryptoModule.signAuditHead(
          keys,
          Number(snapshot.head.last_seq),
          snapshot.head.last_entry_hash
        )
      ))
  ) {
    throw new Error('Existing database audit head does not match the verified chain.');
  }

  const newHeadMac = cryptoModule.signAuditHead(keys, actualSeq, newActualHash);
  return { rebuilt, legacyActors, actualSeq, oldActualHash, newActualHash, newHeadMac };
}

async function verifyExternalHead(migration) {
  const fileHead = await audit.readHeadFile();
  if (migration.actualSeq > 0 && !fileHead) {
    throw new Error('External audit head is missing for a non-empty chain.');
  }
  if (!fileHead) return null;
  if (
    !validHex(fileHead.entry_hash) ||
    !validHex(fileHead.head_mac) ||
    !cryptoModule.macMatches(
      fileHead.head_mac,
      cryptoModule.signAuditHead(keys, fileHead.seq, fileHead.entry_hash)
    ) ||
    fileHead.seq !== migration.actualSeq ||
    !cryptoModule.macMatches(fileHead.entry_hash, migration.oldActualHash)
  ) {
    throw new Error('External audit head does not match the existing verified chain.');
  }
  return fileHead;
}

function headDocument(migration) {
  return (
    JSON.stringify(
      {
        _comment:
          'Signed copy of the audit chain head, kept outside the database so ' +
          'tail deletion cannot be concealed.',
        seq: migration.actualSeq,
        entry_hash: migration.newActualHash,
        head_mac: migration.newHeadMac,
        written_at: new Date().toISOString(),
        migration: 'audit-actor-index/v1-to-dedicated-key',
      },
      null,
      2
    ) + '\n'
  );
}

async function stageHead(document) {
  const directory = path.dirname(audit.HEAD_FILE);
  await fsp.mkdir(directory, { recursive: true });
  const pending = path.join(
    directory,
    `.audit-head.${process.pid}.${cryptoModule.randomToken(8)}.migration-pending`
  );
  const handle = await fsp.open(pending, 'wx', 0o600);
  try {
    await handle.writeFile(document, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
  return pending;
}

async function publishHead(pending) {
  const rollback = `${audit.HEAD_FILE}.${process.pid}.${cryptoModule.randomToken(8)}.migration-old`;
  let oldMoved = false;
  try {
    try {
      await fsp.rename(audit.HEAD_FILE, rollback);
      oldMoved = true;
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
    await fsp.rename(pending, audit.HEAD_FILE);
    if (oldMoved) await fsp.unlink(rollback);
  } catch (err) {
    if (oldMoved) await fsp.rename(rollback, audit.HEAD_FILE).catch(() => {});
    throw err;
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    help();
    return;
  }

  const admin = loadAdminCredentials({ purpose: 'Audit actor-index migration' });
  const connection = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    database: config.db.database,
    dateStrings: true,
  });

  let pending = null;
  try {
    const initial = buildMigration(await readSnapshot(connection));
    await verifyExternalHead(initial);
    console.log(`Verified audit chain: ${initial.rebuilt.length} entries.`);
    console.log(`Legacy actor indexes requiring migration: ${initial.legacyActors}.`);

    if (initial.legacyActors === 0) {
      console.log('No migration is needed.');
      return;
    }
    if (!options.apply) {
      console.log('Read-only plan complete. Stop the server, verify a .cvbak, then add --apply.');
      return;
    }

    pending = await stageHead(headDocument(initial));
    await connection.beginTransaction();
    try {
      const locked = buildMigration(await readSnapshot(connection, true));
      await verifyExternalHead(locked);
      if (
        locked.legacyActors !== initial.legacyActors ||
        locked.actualSeq !== initial.actualSeq ||
        !cryptoModule.macMatches(locked.oldActualHash, initial.oldActualHash)
      ) {
        throw new Error('Audit log changed after preflight; retry with the server stopped.');
      }

      for (const row of locked.rebuilt) {
        const [result] = await connection.execute(
          `UPDATE audit_log
              SET actor_blind_index = ?, row_mac = ?, prev_hash = ?, entry_hash = ?
            WHERE seq = ? AND entry_hash = ?`,
          [
            row.actorBlindIndex,
            row.rowMac,
            row.prevHash,
            row.entryHash,
            row.seq,
            row.previousStoredHash,
          ]
        );
        if (result.affectedRows !== 1) {
          throw new Error(`Concurrent change detected at audit row ${row.seq}.`);
        }
      }
      const [headUpdate] = await connection.execute(
        `UPDATE audit_chain_head
            SET last_seq = ?, last_entry_hash = ?, head_mac = ?
          WHERE id = 1`,
        [locked.actualSeq, locked.newActualHash, locked.newHeadMac]
      );
      if (headUpdate.affectedRows !== 1) throw new Error('Database head update failed.');
      await connection.commit();
    } catch (err) {
      await connection.rollback().catch(() => {});
      throw err;
    }

    await publishHead(pending);
    pending = null;
    const verified = await audit.verifyChain();
    if (!verified.ok) {
      throw new Error(
        `Post-migration audit verification failed with ${verified.problems.length} problem(s).`
      );
    }
    console.log(
      `Migration complete: ${initial.legacyActors} actor index(es), ` +
        `${verified.entries} chained entries, both signed heads verified.`
    );
  } finally {
    if (pending) {
      await fsp.unlink(pending).catch(() => {});
    }
    await connection.end().catch(() => {});
    await db.close().catch(() => {});
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`Audit index migration FAILED: ${err.message}`);
    process.exitCode = 1;
  });
}

module.exports = { buildMigration, parseArgs, main };
