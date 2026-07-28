/**
 * Non-mutating regression tests for scripts/rotate-key.js.
 *
 * The safety property is intentionally simple enough to prove statically:
 * rotate-key.js must not import configuration, a DB driver, or filesystem APIs.
 * The subprocess checks additionally prove that help works without a valid vault,
 * every rotation attempt is refused, and a legacy command-line key is never
 * repeated in output.
 */

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const projectRoot = path.resolve(__dirname, '..');
const scriptPath = path.join(__dirname, 'rotate-key.js');
const source = fs.readFileSync(scriptPath, 'utf8');

function run(args, env = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: projectRoot,
    env,
    encoding: 'utf8',
    windowsHide: true,
  });
}

function combined(result) {
  return `${result.stdout || ''}${result.stderr || ''}`;
}

// A future edit cannot accidentally reconnect the disabled command to mutable
// application state without making this test fail loudly.
for (const forbidden of [
  "require('../src/config')",
  "require('../src/crypto')",
  "require('./lib/admin-db')",
  "require('mysql2",
  "require('node:fs",
  "require('fs",
]) {
  assert.equal(
    source.includes(forbidden),
    false,
    `rotate-key.js must not contain mutable dependency ${forbidden}`
  );
}

const help = run(['--help'], {});
assert.equal(help.status, 0, '--help must succeed with an empty environment');
assert.match(help.stdout, /ROTATION IS DISABLED IN THIS RELEASE/);
assert.match(help.stdout, /\.cvbak/);
assert.match(help.stdout, /npm run db:restore -- --file/);
assert.doesNotMatch(help.stdout, /mysqldump\s+-/i);

const noArgs = run([], {});
assert.equal(noArgs.status, 2, 'an attempted rotation must use the refusal exit code');
assert.match(noArgs.stderr, /REFUSING TO ROTATE THE ENCRYPTION KEY/);
assert.match(noArgs.stderr, /no database row or file was changed/i);

const sentinel = 'ROTATION_SECRET_MUST_NEVER_APPEAR_7f4b11';
const legacy = run(['--new-key', sentinel, '--yes'], {});
assert.equal(legacy.status, 2, 'legacy mutation syntax must be refused');
assert.equal(
  combined(legacy).includes(sentinel),
  false,
  'a command-line secret must never be copied into output'
);

const helpWithLegacySecret = run(['--new-key', sentinel, '--help'], {});
assert.equal(helpWithLegacySecret.status, 0, '--help wins before any legacy argument handling');
assert.equal(
  combined(helpWithLegacySecret).includes(sentinel),
  false,
  'help must not echo an adjacent command-line secret'
);

console.log('Key-rotation safety gate: all non-mutating checks passed.');
