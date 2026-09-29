/**
 * scripts/security-test.js
 * ---------------------------------------------------------------------------
 * Focused, non-destructive regression tests for the security boundaries that
 * are easy to weaken accidentally.
 *
 * This suite:
 *   - never connects to MySQL;
 *   - never loads or writes .env;
 *   - uses only synthetic keys and identities;
 *   - writes only below one verified mkdtemp directory; and
 *   - redacts secret-shaped or identity-shaped text from failure output.
 *
 * It is deliberately executable as a script and importable as a module:
 *
 *     node scripts/security-test.js
 */

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const cryptoModule = require('../src/crypto');

const KEY_NAMES = Object.freeze([
  'encryption',
  'blindIndex',
  'mac',
  'fingerprint',
  'session',
  'allowlist',
  'otp',
  'auditActorIndex',
  'auditChain',
  'backup',
  'backupMac',
]);

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

function expectThrows(fn, message) {
  let threw = false;
  try {
    fn();
  } catch {
    threw = true;
  }
  expect(threw, message);
}

async function expectRejects(fn, message) {
  let rejected = false;
  try {
    await fn();
  } catch {
    rejected = true;
  }
  expect(rejected, message);
}

function redact(message) {
  return String(message || 'unspecified failure')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu, '[redacted-address]')
    .replace(/\b[0-9a-f]{64}\b/giu, '[redacted-hex]')
    .replace(/\b\d{6}\b/gu, '[redacted-code]')
    .replace(/(password|secret|key)\s*[:=]\s*\S+/giu, '$1=[redacted]');
}

function samePath(left, right) {
  const a = path.resolve(left);
  const b = path.resolve(right);
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function assertSafeTempRoot(tempRoot) {
  const resolved = path.resolve(tempRoot);
  const expectedParent = path.resolve(os.tmpdir());
  expect(
    samePath(path.dirname(resolved), expectedParent),
    'temporary directory is not a direct child of the operating-system temp directory'
  );
  expect(
    path.basename(resolved).startsWith('cv-security-test-'),
    'temporary directory does not have the security-test prefix'
  );
  return resolved;
}

async function removeSafeTempRoot(tempRoot) {
  const resolved = assertSafeTempRoot(tempRoot);
  await fsp.rm(resolved, { recursive: true, force: true });
}

function syntheticMaster(label) {
  return crypto
    .createHash('sha256')
    .update(`cv-collector/security-regression/${label}`, 'utf8')
    .digest('hex');
}

function sealLegacyBackupV1(keys, plaintext) {
  const iv = crypto.randomBytes(cryptoModule.IV_BYTES);
  const cipher = crypto.createCipheriv(cryptoModule.CIPHER_ALGORITHM, keys.backup, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const body = Buffer.concat([cryptoModule.BACKUP_MAGIC_V1, iv, ciphertext]);
  const mac = crypto.createHmac('sha256', keys.mac).update(body).digest();
  return Buffer.concat([body, mac]);
}

function tamperedCopy(buffer) {
  const changed = Buffer.from(buffer);
  const offset = cryptoModule.BACKUP_MAGIC.length + 1;
  changed[offset] ^= 0x01;
  return changed;
}

function fakeConfig(tempRoot, keys) {
  return Object.freeze({
    env: 'test',
    isProduction: false,
    projectRoot: tempRoot,
    appName: 'Security Regression',
    db: Object.freeze({
      host: '127.0.0.1',
      port: 1,
      user: 'synthetic_app',
      password: crypto.randomBytes(16).toString('hex'),
      database: 'synthetic_cv',
      connectionLimit: 1,
    }),
    smtp: Object.freeze({
      host: '',
      port: 587,
      user: '',
      password: '',
      from: 'no-reply@localhost',
      configured: false,
    }),
    otp: Object.freeze({ ttlSeconds: 600 }),
    encryption: Object.freeze({ enabled: true, keys }),
  });
}

function installSyntheticConfig(tempRoot, keys) {
  const modulePaths = [
    require.resolve('../src/config'),
    require.resolve('../src/db'),
    require.resolve('../src/mailer'),
  ];
  const previous = new Map(modulePaths.map((modulePath) => [modulePath, require.cache[modulePath]]));

  for (const modulePath of modulePaths) delete require.cache[modulePath];

  const configPath = modulePaths[0];
  require.cache[configPath] = {
    id: configPath,
    filename: configPath,
    loaded: true,
    exports: fakeConfig(tempRoot, keys),
  };

  return {
    db: require('../src/db'),
    mailer: require('../src/mailer'),
    restore() {
      for (const modulePath of modulePaths) {
        delete require.cache[modulePath];
        const oldModule = previous.get(modulePath);
        if (oldModule) require.cache[modulePath] = oldModule;
      }
    },
  };
}

function grantRows(lines) {
  return lines.map((line, index) => ({ [`synthetic_grant_${index}`]: line }));
}

function fakeGrantConnection(lines) {
  return {
    async query(sql) {
      expect(sql === 'SHOW GRANTS', 'grant verifier issued an unexpected query');
      return [grantRows(lines)];
    },
  };
}

function exactApplicationGrants() {
  return [
    'GRANT USAGE ON *.* TO `synthetic_app`@`localhost`',
    'GRANT SELECT, INSERT, UPDATE ON `synthetic_cv`.`candidates` TO `synthetic_app`@`localhost`',
    'GRANT SELECT, INSERT ON `synthetic_cv`.`resumes` TO `synthetic_app`@`localhost`',
    'GRANT SELECT, INSERT ON `synthetic_cv`.`audit_log` TO `synthetic_app`@`localhost`',
    'GRANT SELECT, UPDATE ON `synthetic_cv`.`audit_chain_head` TO `synthetic_app`@`localhost`',
    'GRANT SELECT ON `synthetic_cv`.`v_candidate_submissions` TO `synthetic_app`@`localhost`',
  ];
}

async function main() {
  const results = { passed: 0, failed: 0 };
  const tempRoot = assertSafeTempRoot(
    await fsp.mkdtemp(path.join(path.resolve(os.tmpdir()), 'cv-security-test-'))
  );
  const keys = cryptoModule.createKeyRing(syntheticMaster('primary'));
  const otherKeys = cryptoModule.createKeyRing(syntheticMaster('wrong-key'));
  let injected = null;

  async function test(description, fn) {
    try {
      await fn();
      results.passed += 1;
      console.log(`PASS  ${description}`);
    } catch (err) {
      results.failed += 1;
      console.error(`FAIL  ${description}: ${redact(err && err.message)}`);
    }
  }

  try {
    injected = installSyntheticConfig(tempRoot, keys);
    const { db, mailer } = injected;

    await test('key ring exposes exactly eleven purpose-specific keys', () => {
      expect(Object.isFrozen(keys), 'key ring object is not frozen');
      expect(Object.keys(keys).length === KEY_NAMES.length, 'key ring has an unexpected key count');
      for (const name of KEY_NAMES) {
        expect(Buffer.isBuffer(keys[name]), `derived ${name} key is not a Buffer`);
        expect(keys[name].length === cryptoModule.KEY_BYTES, `derived ${name} key has wrong size`);
      }
      expect(!Object.hasOwn(keys, 'master'), 'key ring exposes master key material');
    });

    await test('all eleven derived keys are pairwise distinct', () => {
      for (let left = 0; left < KEY_NAMES.length; left += 1) {
        for (let right = left + 1; right < KEY_NAMES.length; right += 1) {
          expect(
            !keys[KEY_NAMES[left]].equals(keys[KEY_NAMES[right]]),
            'two purpose-specific keys are identical'
          );
        }
      }
    });

    await test('a different master changes every derived key', () => {
      for (const name of KEY_NAMES) {
        expect(!keys[name].equals(otherKeys[name]), `derived ${name} key ignored the master key`);
      }
    });

    await test('email normalization preserves meaningful punctuation', () => {
      const normalized = cryptoModule.normalizeEmail(
        ' \u200bA-B+Tag@Example.Invalid\u0000 '
      );
      expect(
        normalized === 'a-b+tag@example.invalid',
        'normalization removed or changed meaningful punctuation'
      );

      const variants = [
        'ab@example.invalid',
        'a-b@example.invalid',
        'a+b@example.invalid',
      ];
      expect(
        new Set(variants.map((value) => cryptoModule.blindIndex(keys, value))).size ===
          variants.length,
        'candidate indexes collide after punctuation normalization'
      );
      expect(
        new Set(variants.map((value) => cryptoModule.auditActorBlindIndex(keys, value))).size ===
          variants.length,
        'audit actor indexes collide after punctuation normalization'
      );
    });

    await test('canonical email variants map consistently without cross-index correlation', () => {
      const first = '  Case.Test+One@Example.Invalid ';
      const second = '\u200bcase.test+one@example.invalid\u0000';
      const candidateFirst = cryptoModule.blindIndex(keys, first);
      const candidateSecond = cryptoModule.blindIndex(keys, second);
      const auditFirst = cryptoModule.auditActorBlindIndex(keys, first);
      const auditSecond = cryptoModule.auditActorBlindIndex(keys, second);

      expect(candidateFirst === candidateSecond, 'candidate normalization is inconsistent');
      expect(auditFirst === auditSecond, 'audit actor normalization is inconsistent');
      expect(candidateFirst !== auditFirst, 'candidate and audit actor indexes are correlatable');
    });

    await test('MAC comparison accepts only equal, well-formed SHA-256 hex values', () => {
      const valid = cryptoModule.computeRowMac(keys, ['synthetic', Buffer.from([0, 1, 2])]);
      const changed = `${valid[0] === '0' ? '1' : '0'}${valid.slice(1)}`;
      expect(cryptoModule.macMatches(valid, valid), 'equal MACs did not match');
      expect(cryptoModule.macMatches(valid, valid.toUpperCase()), 'hex case changed MAC result');
      expect(!cryptoModule.macMatches(valid, changed), 'different MACs matched');
    });

    await test('MAC comparison fails closed for malformed untrusted values', () => {
      const valid = cryptoModule.computeRowMac(keys, []);
      const malformed = [
        null,
        undefined,
        '',
        '00',
        'g'.repeat(64),
        '0'.repeat(63),
        '0'.repeat(65),
        Buffer.alloc(32),
        {},
        [],
      ];
      for (const value of malformed) {
        let result;
        assert.doesNotThrow(() => {
          result = cryptoModule.macMatches(valid, value);
        });
        expect(result === false, 'malformed MAC input did not fail closed');
      }
    });

    const backupPlaintext = Buffer.from(
      'synthetic encrypted-backup regression payload',
      'utf8'
    );
    const backupV2 = cryptoModule.encryptBackup(keys, backupPlaintext);
    const backupV1 = sealLegacyBackupV1(keys, backupPlaintext);

    await test('backup v2 uses current magic and decrypts losslessly', () => {
      expect(
        backupV2.subarray(0, cryptoModule.BACKUP_MAGIC.length).equals(cryptoModule.BACKUP_MAGIC),
        'new backup did not use the current format marker'
      );
      expect(
        cryptoModule.decryptBackup(keys, backupV2).equals(backupPlaintext),
        'backup v2 round trip changed bytes'
      );
    });

    await test('backup v2 rejects tampering and a wrong key', () => {
      expectThrows(
        () => cryptoModule.decryptBackup(keys, tamperedCopy(backupV2)),
        'tampered backup v2 was accepted'
      );
      expectThrows(
        () => cryptoModule.decryptBackup(otherKeys, backupV2),
        'backup v2 opened with the wrong key'
      );
      expectThrows(
        () =>
          cryptoModule.decryptBackup(
            { ...keys, backupMac: otherKeys.backupMac },
            backupV2
          ),
        'backup v2 did not depend on the backup-only MAC key'
      );
    });

    await test('legacy backup v1 remains decryptable', () => {
      expect(
        backupV1
          .subarray(0, cryptoModule.BACKUP_MAGIC_V1.length)
          .equals(cryptoModule.BACKUP_MAGIC_V1),
        'legacy test backup has the wrong format marker'
      );
      expect(
        cryptoModule.decryptBackup(keys, backupV1).equals(backupPlaintext),
        'backup v1 compatibility round trip changed bytes'
      );
    });

    await test('legacy backup v1 rejects tampering and a wrong key', () => {
      expectThrows(
        () => cryptoModule.decryptBackup(keys, tamperedCopy(backupV1)),
        'tampered backup v1 was accepted'
      );
      expectThrows(
        () => cryptoModule.decryptBackup(otherKeys, backupV1),
        'backup v1 opened with the wrong key'
      );
      expectThrows(
        () => cryptoModule.decryptBackup({ ...keys, mac: otherKeys.mac }, backupV1),
        'backup v1 did not retain its legacy MAC-key dependency'
      );
    });

    const developmentAddress = 'framing-test@example.invalid';
    const developmentCode = '314159';

    await test('development-code fallback is confined to the temporary root and encrypted', async () => {
      const relativeLog = path.relative(tempRoot, mailer.LOG_FILE);
      expect(
        relativeLog !== '' && !relativeLog.startsWith('..') && !path.isAbsolute(relativeLog),
        'development log escaped the temporary project root'
      );
      expect(path.extname(mailer.LOG_FILE) === '.enc', 'development log is not an .enc file');

      const originalLog = console.log;
      const originalError = console.error;
      let fallbackErrors = 0;
      let delivery;
      console.log = () => {};
      console.error = () => {
        fallbackErrors += 1;
      };
      try {
        delivery = await mailer.sendLoginCode(developmentAddress, developmentCode);
      } finally {
        console.log = originalLog;
        console.error = originalError;
      }

      expect(fallbackErrors === 0, 'development fallback reported a write error');
      expect(delivery && delivery.via === 'console', 'development fallback used an unexpected path');

      const onDisk = await fsp.readFile(mailer.LOG_FILE);
      expect(
        !onDisk.includes(Buffer.from(developmentAddress, 'utf8')),
        'development log contains a plaintext identity'
      );
      expect(
        !onDisk.includes(Buffer.from(developmentCode, 'utf8')),
        'development log contains a plaintext login code'
      );
      expect(onDisk.length > 4, 'development log frame is empty');
      const frameLength = onDisk.readUInt32BE(0);
      expect(frameLength === onDisk.length - 4, 'development log frame length is inconsistent');
      expect(
        onDisk
          .subarray(4, 4 + cryptoModule.FILE_MAGIC.length)
          .equals(cryptoModule.FILE_MAGIC),
        'development log frame is not an encrypted file blob'
      );

      const records = await mailer.readDevelopmentCodes();
      expect(records.length === 1, 'development log reader returned the wrong record count');
      expect(records[0].to === developmentAddress, 'development log identity did not round trip');
      expect(records[0].code === developmentCode, 'development log code did not round trip');
    });

    await test('development-code framing rejects ciphertext tampering', async () => {
      const original = await fsp.readFile(mailer.LOG_FILE);
      const changed = Buffer.from(original);
      changed[changed.length - 1] ^= 0x01;
      await fsp.writeFile(mailer.LOG_FILE, changed);
      try {
        await expectRejects(
          () => mailer.readDevelopmentCodes(),
          'tampered development-code ciphertext was accepted'
        );
      } finally {
        await fsp.writeFile(mailer.LOG_FILE, original);
      }
    });

    await test('development-code framing rejects truncated length headers', async () => {
      const original = await fsp.readFile(mailer.LOG_FILE);
      await fsp.writeFile(mailer.LOG_FILE, original.subarray(0, 2));
      try {
        await expectRejects(
          () => mailer.readDevelopmentCodes(),
          'truncated development-code frame was accepted'
        );
      } finally {
        await fsp.writeFile(mailer.LOG_FILE, original);
      }
    });

    await test('grant parser recognizes exact table grants and rejects role syntax', () => {
      const parsed = db.parseGrantLine(
        'GRANT SELECT, INSERT, UPDATE ON `synthetic_cv`.`candidates` TO `synthetic_app`@`localhost`'
      );
      expect(parsed !== null, 'ordinary table grant was not parsed');
      expect(parsed.scope === 'synthetic_cv.candidates', 'quoted grant scope was parsed incorrectly');
      expect(
        parsed.privileges.join(',') === 'SELECT,INSERT,UPDATE',
        'grant privileges were parsed incorrectly'
      );
      expect(
        db.parseGrantLine(
          'GRANT `synthetic_role`@`%` TO `synthetic_app`@`localhost`'
        ) === null,
        'role grant was mistaken for a table grant'
      );
    });

    await test('exact least-privilege application grants are accepted', async () => {
      const accepted = await db.verifyLeastPrivilegeGrants(
        fakeGrantConnection(exactApplicationGrants())
      );
      expect(accepted === true, 'exact application grants were rejected');
    });

    await test('database-wide wildcard grants are rejected', async () => {
      const unsafe = exactApplicationGrants().filter(
        (line) => !line.includes('`synthetic_cv`.`candidates`')
      );
      unsafe.push(
        'GRANT SELECT, INSERT, UPDATE ON `synthetic_cv`.* TO `synthetic_app`@`localhost`'
      );
      await expectRejects(
        () => db.verifyLeastPrivilegeGrants(fakeGrantConnection(unsafe)),
        'database-wide wildcard grant was accepted'
      );
    });

    await test('assigned roles are rejected even alongside exact grants', async () => {
      const unsafe = [
        ...exactApplicationGrants(),
        'GRANT `synthetic_role`@`%` TO `synthetic_app`@`localhost`',
      ];
      await expectRejects(
        () => db.verifyLeastPrivilegeGrants(fakeGrantConnection(unsafe)),
        'role assignment was accepted'
      );
    });

    await test('extra DELETE privilege is rejected', async () => {
      const unsafe = exactApplicationGrants().map((line) =>
        line.includes('`synthetic_cv`.`candidates`')
          ? line.replace('SELECT, INSERT, UPDATE', 'SELECT, INSERT, UPDATE, DELETE')
          : line
      );
      await expectRejects(
        () => db.verifyLeastPrivilegeGrants(fakeGrantConnection(unsafe)),
        'extra DELETE privilege was accepted'
      );
    });

    await test('missing required privilege is rejected', async () => {
      const incomplete = exactApplicationGrants().map((line) =>
        line.includes('`synthetic_cv`.`candidates`')
          ? line.replace('SELECT, INSERT, UPDATE', 'SELECT, INSERT')
          : line
      );
      await expectRejects(
        () => db.verifyLeastPrivilegeGrants(fakeGrantConnection(incomplete)),
        'missing UPDATE privilege was accepted'
      );
    });

    await test('WITH GRANT OPTION is rejected', async () => {
      const unsafe = exactApplicationGrants().map((line) =>
        line.includes('`synthetic_cv`.`v_candidate_submissions`')
          ? `${line} WITH GRANT OPTION`
          : line
      );
      await expectRejects(
        () => db.verifyLeastPrivilegeGrants(fakeGrantConnection(unsafe)),
        'WITH GRANT OPTION was accepted'
      );
    });

    await test('web config source does not load administrator credentials', async () => {
      const source = await fsp.readFile(path.resolve(__dirname, '../src/config.js'), 'utf8');
      expect(
        !/\brequired\(\s*['"]DB_(?:ADMIN|ROOT)/u.test(source),
        'web config loads an administrator credential'
      );
      expect(
        !/\badmin\s*:\s*Object\.freeze\s*\(/u.test(source),
        'web config exposes an administrator object'
      );
    });

    await test('database client keeps multi-statement execution disabled', async () => {
      const source = await fsp.readFile(path.resolve(__dirname, '../src/db.js'), 'utf8');
      expect(
        /\bmultipleStatements\s*:\s*false\b/u.test(source),
        'database client no longer explicitly disables multiple statements'
      );
    });

    await injected.db.close();
    injected.db = null;
  } finally {
    if (injected) {
      if (injected.db) {
        try {
          await injected.db.close();
        } catch {
          // The synthetic pool never connects; cleanup failure is non-sensitive.
        }
      }
      injected.restore();
    }
    await removeSafeTempRoot(tempRoot);
  }

  const total = results.passed + results.failed;
  console.log(
    `security-test: ${results.passed}/${total} checks passed; no live DB or environment writes`
  );
  if (results.failed > 0) process.exitCode = 1;
  return Object.freeze({ ...results, total });
}

if (require.main === module) {
  main().catch(() => {
    console.error('security-test: fatal setup or cleanup failure (details withheld)');
    process.exitCode = 1;
  });
}

module.exports = { main };
