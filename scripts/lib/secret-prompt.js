/**
 * Minimal no-echo password prompt for a real local terminal.
 *
 * Passwords are returned as Buffers and are never accepted from command-line
 * arguments or environment variables by this module.  Callers own the returned
 * Buffer and must overwrite it with Buffer.fill(0) in a finally block.
 */

'use strict';

const crypto = require('node:crypto');
const { StringDecoder } = require('node:string_decoder');

const DEFAULT_MIN_BYTES = 1;
const DEFAULT_MAX_BYTES = 1024;

class SecretPromptError extends Error {
  constructor(message, code, options) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

class SecretPromptCancelledError extends SecretPromptError {
  constructor() {
    super('Password entry cancelled.', 'ERR_SECRET_PROMPT_CANCELLED');
  }
}

class SecretPromptMismatchError extends SecretPromptError {
  constructor() {
    super('Passwords did not match.', 'ERR_SECRET_PROMPT_MISMATCH');
  }
}

function validateOptions({ stdin, stdout, minBytes, maxBytes }) {
  if (!stdin || stdin.isTTY !== true || typeof stdin.setRawMode !== 'function') {
    throw new SecretPromptError(
      'A local interactive terminal is required for password entry.',
      'ERR_SECRET_PROMPT_NOT_TTY'
    );
  }
  if (!stdout || typeof stdout.write !== 'function') {
    throw new TypeError('Password prompt output must be a writable stream.');
  }
  if (
    !Number.isSafeInteger(minBytes) ||
    !Number.isSafeInteger(maxBytes) ||
    minBytes < 1 ||
    maxBytes < minBytes ||
    maxBytes > DEFAULT_MAX_BYTES
  ) {
    throw new RangeError(
      `Password byte limits must satisfy 1 <= minBytes <= maxBytes <= ${DEFAULT_MAX_BYTES}.`
    );
  }
}

function removeLastCodePoint(value) {
  const codePoints = Array.from(value);
  codePoints.pop();
  return codePoints.join('');
}

/**
 * Read one line in raw mode without echoing any character or placeholder.
 */
function readSecretLine({ prompt, stdin, stdout, minBytes, maxBytes }) {
  validateOptions({ stdin, stdout, minBytes, maxBytes });

  return new Promise((resolve, reject) => {
    const decoder = new StringDecoder('utf8');
    let value = '';
    let settled = false;
    const wasRaw = Boolean(stdin.isRaw);
    const wasPaused = typeof stdin.isPaused === 'function' ? stdin.isPaused() : false;

    function restoreTerminal() {
      stdin.removeListener('data', onData);
      stdin.removeListener('error', onError);
      try {
        stdin.setRawMode(wasRaw);
      } catch {
        // The terminal may already have closed.  There is nothing else to
        // restore, and hiding the original result/error is less helpful.
      }
      if (wasPaused && typeof stdin.pause === 'function') {
        stdin.pause();
      }
    }

    function finish(error, secret) {
      if (settled) return;
      settled = true;
      restoreTerminal();
      try {
        stdout.write('\n');
      } catch {
        // Do not replace a more useful prompt result with an output error.
      }
      value = '';
      if (error) reject(error);
      else resolve(secret);
    }

    function onError(error) {
      finish(
        new SecretPromptError('Password entry failed.', 'ERR_SECRET_PROMPT_IO', {
          cause: error,
        })
      );
    }

    function complete() {
      const bytes = Buffer.from(value, 'utf8');
      if (bytes.length < minBytes || bytes.length > maxBytes) {
        bytes.fill(0);
        finish(
          new SecretPromptError(
            `Password must contain ${minBytes} to ${maxBytes} UTF-8 bytes.`,
            'ERR_SECRET_PROMPT_LENGTH'
          )
        );
        return;
      }
      finish(null, bytes);
    }

    function onData(chunk) {
      if (settled) return;

      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      // Bound a single paste before allocating a potentially enormous string.
      if (bytes.length > maxBytes * 4 + 16) {
        if (Buffer.isBuffer(chunk)) chunk.fill(0);
        finish(
          new SecretPromptError(
            `Password must contain ${minBytes} to ${maxBytes} UTF-8 bytes.`,
            'ERR_SECRET_PROMPT_LENGTH'
          )
        );
        return;
      }

      let decoded;
      try {
        decoded = decoder.write(bytes);
      } finally {
        // Raw terminal chunks may contain the password.  String values cannot
        // be scrubbed in JavaScript, but mutable input buffers can.
        if (Buffer.isBuffer(chunk)) chunk.fill(0);
      }

      for (const character of decoded) {
        if (character === '\u0003') {
          finish(new SecretPromptCancelledError());
          return;
        }
        if (character === '\r' || character === '\n') {
          complete();
          return;
        }
        if (character === '\u007f' || character === '\b') {
          value = removeLastCodePoint(value);
          continue;
        }
        // Ctrl+U clears the current line, matching common terminal behaviour.
        if (character === '\u0015') {
          value = '';
          continue;
        }
        // Ignore other terminal control sequences instead of incorporating
        // invisible control bytes into a password accidentally.
        const codePoint = character.codePointAt(0);
        if (codePoint < 0x20 || codePoint === 0x7f) {
          continue;
        }
        value += character;
        if (Buffer.byteLength(value, 'utf8') > maxBytes) {
          finish(
            new SecretPromptError(
              `Password must contain ${minBytes} to ${maxBytes} UTF-8 bytes.`,
              'ERR_SECRET_PROMPT_LENGTH'
            )
          );
          return;
        }
      }
    }

    try {
      // Disable terminal echo before rendering the prompt.  That closes the
      // small race in which a fast paste could otherwise be echoed while the
      // terminal was still in its normal mode.
      stdin.setRawMode(true);
      stdin.on('data', onData);
      stdin.once('error', onError);
      stdout.write(String(prompt));
      if (typeof stdin.resume === 'function') stdin.resume();
    } catch (error) {
      finish(
        new SecretPromptError('Password entry failed.', 'ERR_SECRET_PROMPT_IO', {
          cause: error,
        })
      );
    }
  });
}

/**
 * Prompt for a password, optionally asking for confirmation.
 *
 * `confirm` may be true, false, or a custom confirmation-prompt string.
 */
async function promptSecret(options = {}) {
  const {
    prompt = 'Vault password: ',
    confirm = false,
    confirmPrompt = 'Confirm vault password: ',
    minBytes = DEFAULT_MIN_BYTES,
    maxBytes = DEFAULT_MAX_BYTES,
    stdin = process.stdin,
    stdout = process.stderr,
  } = options;

  const first = await readSecretLine({
    prompt,
    stdin,
    stdout,
    minBytes,
    maxBytes,
  });

  if (!confirm) return first;

  let second;
  let firstDigest;
  let secondDigest;
  try {
    second = await readSecretLine({
      prompt: typeof confirm === 'string' ? confirm : confirmPrompt,
      stdin,
      stdout,
      minBytes,
      maxBytes,
    });

    // Hash first so timingSafeEqual can also compare inputs of different
    // lengths without revealing the first differing byte.
    firstDigest = crypto.createHash('sha256').update(first).digest();
    secondDigest = crypto.createHash('sha256').update(second).digest();
    if (!crypto.timingSafeEqual(firstDigest, secondDigest)) {
      first.fill(0);
      throw new SecretPromptMismatchError();
    }
    return first;
  } catch (error) {
    first.fill(0);
    throw error;
  } finally {
    if (second) second.fill(0);
    if (firstDigest) firstDigest.fill(0);
    if (secondDigest) secondDigest.fill(0);
  }
}

module.exports = Object.freeze({
  DEFAULT_MIN_BYTES,
  DEFAULT_MAX_BYTES,
  SecretPromptError,
  SecretPromptCancelledError,
  SecretPromptMismatchError,
  readSecretLine,
  promptSecret,
});
