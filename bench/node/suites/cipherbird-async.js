/**
 * The cipherbird package's worker-thread API (cipherbird.async), one hash and
 * one AEAD row, to show what a round trip to the worker costs.
 */
import cb from 'cipherbird';
import { fresh, packageVersion, single } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex, expectSame } from '../lib/check.js';

async function check() {
  expectHex('async sha256', await cb.async.sha256(KAT_INPUT.abc), KAT.sha256);
  const key = fresh(32);
  const ct = await cb.async.xchacha20Encrypt(KAT_INPUT.abc, key);
  expectSame('async xchacha20poly1305', cb.xchacha20Decrypt(ct, key), KAT_INPUT.abc);
}

function cases() {
  const m = fresh(1024);
  const key = fresh(32);
  const async = true;
  const notes = 'each call awaited in turn; arguments and result cross to one worker thread by structured clone';
  return [
    single('sha256', 1024, () => cb.async.sha256(m), { async, notes }),
    single('xchacha20poly1305', 1024, () => cb.async.xchacha20Encrypt(m, key), { async, notes }),
  ];
}

/** The cipherbird.async suite. */
export default async function load() {
  return {
    lib: 'cipherbird-async',
    version: packageVersion('cipherbird'),
    notes: `engine ${cb.version()} through koffi FFI on a worker thread`,
    check,
    cases,
  };
}
