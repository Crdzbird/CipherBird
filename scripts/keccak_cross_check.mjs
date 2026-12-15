#!/usr/bin/env node
/**
 * Compares cipherbird_keccak256 with the independent js-sha3 package for every
 * length from 0 to 512 and a few strings. Keccak-256 (Ethereum, the original
 * 0x01 padding) has no second implementation among the engine's C
 * dependencies; this complements the fixed vectors in tests/test_evm_btc.cpp.
 *
 * scripts/ci/keccak_xcheck.sh builds the library, installs the two packages
 * and runs this. By hand, with js-sha3 and koffi on NODE_PATH:
 *
 *     node scripts/keccak_cross_check.mjs [path-to-libcipherbird_c.dylib]
 *
 * Exits 0 when every digest agrees, 1 on a mismatch or a setup failure.
 */

import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

let keccak256, koffi;
try {
  ({ keccak256 } = require('js-sha3'));
  koffi = require('koffi');
} catch (e) {
  console.error('keccak_cross_check: missing dep (need js-sha3 + koffi):', e.message);
  process.exit(1);
}

const libPath = process.argv[2]
  || process.env.CIPHERBIRD_LIBRARY
  || 'build/release/libcipherbird_c.dylib';

let lib;
try {
  lib = koffi.load(libPath);
} catch (e) {
  console.error(`keccak_cross_check: cannot load ${libPath}:`, e.message);
  process.exit(1);
}

const CryptoBuffer = koffi.struct('CryptoBuffer', { data: 'void *', len: 'size_t' });
const cipherbird_keccak256 = lib.func('int32_t cipherbird_keccak256(uint8_t *msg, size_t len, _Out_ CryptoBuffer *out)');
const cipherbird_buffer_free = lib.func('void cipherbird_buffer_free(CryptoBuffer *buf)');
const cipherbird_last_error = lib.func('const char *cipherbird_last_error(void)');

function nativeKeccak(buf) {
  const res = {};
  const status = cipherbird_keccak256(buf, buf.length, res);
  if (status !== 0) {
    throw new Error(`native keccak256 failed (${status}): ${cipherbird_last_error()}`);
  }
  const n = Number(res.len);
  const out = Buffer.from(koffi.decode(res.data, 'uint8_t', n)).toString('hex');
  cipherbird_buffer_free(res);
  return out;
}

let checked = 0, mismatches = 0;

for (let len = 0; len <= 512; len++) {
  const buf = Buffer.alloc(len);
  for (let i = 0; i < len; i++) buf[i] = i & 0xff;
  const ref = keccak256(buf);
  const got = nativeKeccak(buf);
  checked++;
  if (ref !== got) {
    mismatches++;
    console.error(`MISMATCH len=${len}\n  ref=${ref}\n  got=${got}`);
  }
}

for (const s of ['', 'abc', 'The quick brown fox jumps over the lazy dog']) {
  const buf = Buffer.from(s, 'utf8');
  const ref = keccak256(buf);
  const got = nativeKeccak(buf);
  checked++;
  if (ref !== got) {
    mismatches++;
    console.error(`MISMATCH "${s}"\n  ref=${ref}\n  got=${got}`);
  }
}

if (mismatches === 0) {
  console.log(`keccak_cross_check: OK - ${checked} inputs match js-sha3 exactly`);
  process.exit(0);
}
console.error(`keccak_cross_check: FAILED - ${mismatches}/${checked} mismatched`);
process.exit(1);
