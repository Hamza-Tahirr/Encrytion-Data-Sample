/**
 * config-source.js
 * ---------------------------------------------------------------------------
 * The application configuration boundary.
 *
 * Two supported sources, in priority order.
 *
 * 1. THE VAULT. scripts/lib/vault-preload.js installs one immutable, in-memory
 *    registry before the real entry point is loaded, decrypted from .env.vault
 *    with a password typed at a terminal. Secrets are deliberately never copied
 *    into process.env. This is the stronger option and it remains the default
 *    whenever a vault is present.
 *
 * 2. A PLAINTEXT .env FILE, read directly. This is the fallback, used only when
 *    no vault registry has been installed.
 *
 * ===========================================================================
 *  WHY THE PLAINTEXT FALLBACK EXISTS
 * ===========================================================================
 * This file previously threw rather than reading .env, on the reasoning that a
 * process-environment fallback silently weakens the vault. That reasoning is
 * sound and the trade-off was made deliberately the other way, so it is worth
 * recording honestly rather than quietly reverting.
 *
 * The vault requires a password typed at a real terminal on every launch - of the
 * server and of every CLI tool. There is no argv or environment channel for it, by
 * design. For this project that meant `npm start` could not run unattended at all,
 * and neither could db:show, audit:verify or db:backup. The owner's decision was
 * that the master key stays in .env.
 *
 * WHAT THE FALLBACK GIVES UP, stated plainly: the key sits on disk in plaintext,
 * so anything able to run code as this Windows account can read it. The vault
 * would have required a password as well.
 *
 * WHAT STILL PROTECTS IT, and this is not nothing:
 *   * .env is restricted by ACL to this account and SYSTEM only - no
 *     Authenticated Users, no BUILTIN\Users. Verify with: icacls .env
 *   * .env is in .gitignore, and the pre-push audit checks the whole tree and
 *     the git history for the key on every push.
 *   * The key in .env is the MASTER key. Nine sub-keys are derived from it with
 *     HKDF, and the one handed to MySQL for AES_DECRYPT is a sub-key - so a DBA
 *     given database-level decryption still cannot compute a blind index, forge a
 *     row MAC, or rewrite the audit chain.
 *
 * The vault path is untouched and still wins when a vault exists, so sealing later
 * needs no code change - only `npm run vault:seal`.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const PROTOCOL = 'cv-config-pipe/v1';
const MAX_PIPE_BYTES = 512 * 1024;
const MAX_ENTRIES_PER_SCOPE = 512;
const MAX_KEY_BYTES = 128;
const MAX_VALUE_BYTES = 128 * 1024;
const VALID_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const VALID_SCOPES = new Set(['app', 'admin']);

let installed = null;

const PROJECT_ROOT = path.resolve(__dirname, '..');
const LEGACY_PATHS = Object.freeze({
  app: path.join(PROJECT_ROOT, '.env'),
  admin: path.join(PROJECT_ROOT, '.env.admin'),
});

/* Parsed once and frozen. Re-reading the file on every lookup would mean an
 * edit halfway through startup could produce a configuration no single version of
 * the file ever described - and config is read hundreds of times per boot. */
let legacyCache = null;

function own(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

/**
 * Read the plaintext .env / .env.admin pair, when no vault registry is installed.
 *
 * Values go through the same sanitizeScope() used by the vault path, so both
 * sources get identical validation - key shape, string types, size limits - and a
 * null-prototype registry. That last point matters: dotenv returns an ordinary
 * object, so a line reading `__proto__=...` would otherwise land on the prototype
 * rather than as a setting.
 */
function loadLegacy() {
  if (legacyCache !== null) return legacyCache;

  // Required lazily: nothing loads dotenv when a vault is in use.
  const dotenv = require('dotenv');

  const parseIfPresent = (target, label) => {
    let bytes;
    try {
      bytes = fs.readFileSync(target);
    } catch (err) {
      if (err.code === 'ENOENT') return null;
      throw err;
    }
    return sanitizeScope(dotenv.parse(bytes), label);
  };

  legacyCache = Object.freeze({
    app: parseIfPresent(LEGACY_PATHS.app, 'Application'),
    admin: parseIfPresent(LEGACY_PATHS.admin, 'Administrator'),
  });
  return legacyCache;
}

/** The registry for a scope, from the vault if installed, otherwise from disk. */
function resolveRegistry(scope) {
  if (installed !== null) {
    const registry = installed[scope];
    if (registry === null) {
      throw new Error('Administrator configuration was not unlocked for this process.');
    }
    return registry;
  }

  const registry = loadLegacy()[scope];
  if (registry === null) {
    throw new Error(
      scope === 'admin'
        ? 'No administrator configuration found. Create .env.admin with DB_ADMIN_USER and ' +
          'DB_ADMIN_PASSWORD, or seal a vault with: npm run vault:seal'
        : 'No configuration found. Copy .env.example to .env and fill it in, or seal a ' +
          'vault with: npm run vault:seal'
    );
  }
  return registry;
}

function assertScope(scope) {
  if (!VALID_SCOPES.has(scope)) {
    throw new TypeError('Configuration scope must be "app" or "admin".');
  }
}

function assertKey(key) {
  if (
    typeof key !== 'string' ||
    !VALID_KEY.test(key) ||
    Buffer.byteLength(key, 'utf8') > MAX_KEY_BYTES
  ) {
    throw new TypeError('Configuration key is invalid.');
  }
}

function sanitizeScope(input, label) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError(`${label} configuration must be an object.`);
  }

  const entries = Object.entries(input);
  if (entries.length > MAX_ENTRIES_PER_SCOPE) {
    throw new TypeError(`${label} configuration contains too many settings.`);
  }

  const clean = Object.create(null);
  for (const [key, value] of entries) {
    assertKey(key);
    if (typeof value !== 'string') {
      throw new TypeError(`${label} configuration values must be strings.`);
    }
    if (Buffer.byteLength(value, 'utf8') > MAX_VALUE_BYTES) {
      throw new TypeError(`${label} configuration contains an oversized value.`);
    }
    clean[key] = value;
  }

  return Object.freeze(clean);
}

/**
 * Install a runtime payload exactly once.
 *
 * This is intentionally a one-way operation: production code cannot replace a
 * trusted registry after modules have started reading it.
 */
function installRuntimeConfig(payload) {
  if (installed !== null) {
    throw new Error('Runtime configuration is already installed.');
  }
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new TypeError('Runtime configuration payload is invalid.');
  }

  const allowedFields = new Set(['protocol', 'app', 'admin']);
  if (Object.keys(payload).some((key) => !allowedFields.has(key))) {
    throw new TypeError('Runtime configuration payload has unknown fields.');
  }
  if (payload.protocol !== PROTOCOL) {
    throw new TypeError('Runtime configuration protocol is unsupported.');
  }
  if (!own(payload, 'app')) {
    throw new TypeError('Runtime application configuration is missing.');
  }

  const app = sanitizeScope(payload.app, 'Application');
  let admin = null;
  if (own(payload, 'admin') && payload.admin !== null) {
    admin = sanitizeScope(payload.admin, 'Administrator');
  }

  installed = Object.freeze({ app, admin });
}

/**
 * Return one setting from the installed authenticated registry.
 */
function get(key, scope = 'app') {
  assertKey(key);
  assertScope(scope);

  const registry = resolveRegistry(scope);
  return own(registry, key) ? registry[key] : undefined;
}

function has(key, scope = 'app') {
  return get(key, scope) !== undefined;
}

/**
 * Return the immutable scope registry. This is mainly for tightly scoped CLI
 * plumbing; application modules should normally request individual settings.
 */
function getAll(scope = 'app') {
  assertScope(scope);
  return resolveRegistry(scope);
}

/**
 * Is configuration available for this scope?
 *
 * "Available" now means from either source. A caller asking this is deciding
 * whether it can read settings at all - and it can, whether they came from the
 * vault or from .env. Use fromVault() when the distinction actually matters, for
 * instance when reporting how the process was launched.
 */
function isInstalled(scope) {
  const check = (target) => {
    if (installed !== null) return installed[target] !== null;
    try {
      return loadLegacy()[target] !== null;
    } catch {
      return false;
    }
  };

  if (scope === undefined) return check('app');
  assertScope(scope);
  return check(scope);
}

/** True only when the settings came from a decrypted vault, not from plaintext. */
function fromVault() {
  return installed !== null;
}

function assertInstalled(scope = 'app') {
  assertScope(scope);
  if (!isInstalled(scope)) {
    throw new Error(
      scope === 'admin'
        ? 'No administrator configuration found. Create .env.admin, or seal a vault with: ' +
          'npm run vault:seal'
        : 'No configuration found. Copy .env.example to .env and fill it in, or seal a vault ' +
          'with: npm run vault:seal'
    );
  }
}

module.exports = Object.freeze({
  PROTOCOL,
  MAX_PIPE_BYTES,
  installRuntimeConfig,
  install: installRuntimeConfig,
  get,
  read: get,
  getAll,
  snapshot: getAll,
  has,
  isInstalled,
  fromVault,
  assertInstalled,
});
