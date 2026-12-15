/*
 * The errors of the engine. Every fallible C function returns a status (C ABI
 * v4); a nonzero one becomes a CipherBirdError carrying that status, its
 * CIPHERBIRD_* name and the engine's message for the failure.
 */
'use strict';

/** The CIPHERBIRD_* status codes of C ABI v4. New codes may appear in a minor engine version. */
const Status = Object.freeze({
  ok: 0, argument: 1, verify: 2, format: 3, unavailable: 4, nomem: 5,
  buffer: 6, state: 7, io: 8, limit: 9, failed: 10, internal: 11,
});

const NAMES = Object.freeze([
  'CIPHERBIRD_OK', 'CIPHERBIRD_E_ARGUMENT', 'CIPHERBIRD_E_VERIFY', 'CIPHERBIRD_E_FORMAT',
  'CIPHERBIRD_E_UNAVAILABLE', 'CIPHERBIRD_E_NOMEM', 'CIPHERBIRD_E_BUFFER', 'CIPHERBIRD_E_STATE',
  'CIPHERBIRD_E_IO', 'CIPHERBIRD_E_LIMIT', 'CIPHERBIRD_E_FAILED', 'CIPHERBIRD_E_INTERNAL',
]);

/** The CIPHERBIRD_* name of a status, such as 'CIPHERBIRD_E_VERIFY'. */
function statusName(status) {
  return NAMES[status] || `CIPHERBIRD_E_UNKNOWN(${status})`;
}

const BRAND = Symbol.for('cipherbird.error');

/** Marks `err` as an engine failure with `status`, so it answers instanceof CipherBirdError. */
function decorate(err, status, name = statusName(status)) {
  Object.defineProperty(err, BRAND, { value: true });
  err.status = status;
  err.statusName = name;
  return err;
}

/**
 * A failed engine call. `status` is the CIPHERBIRD_* code (a value of Status),
 * `statusName` its name and `message` the engine's text for this failure.
 * Branch on `status`; the text is for people and logs. A few calls keep the
 * error class they threw before ABI v4 (RangeError for a token argument, for
 * example); those carry the same fields and also answer instanceof
 * CipherBirdError.
 */
class CipherBirdError extends Error {
  constructor(status, message, name = statusName(status)) {
    super(message || `cipherbird: ${name}`);
    this.name = 'CipherBirdError';
    decorate(this, status, name);
  }

  static [Symbol.hasInstance](x) {
    if (this !== CipherBirdError) return Function.prototype[Symbol.hasInstance].call(this, x);
    return x !== null && typeof x === 'object' && x[BRAND] === true;
  }
}

module.exports = { Status, statusName, decorate, CipherBirdError };
