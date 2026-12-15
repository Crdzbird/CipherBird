/** @noble/hashes: hashes, HMAC and Argon2id in pure JavaScript. */
import { argon2id } from '@noble/hashes/argon2.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { fresh, packageVersion, single, sized } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex } from '../lib/check.js';
import { ARGON2, argon2Password } from './params.js';

const argon2 = (password, salt, t, mKiB) => argon2id(password, salt, { t, m: mKiB, p: ARGON2.p, dkLen: ARGON2.outLen });

function check() {
  const k = KAT_INPUT;
  expectHex('sha256', sha256(k.abc), KAT.sha256);
  expectHex('sha512', sha512(k.abc), KAT.sha512);
  expectHex('blake2b-256', blake2b(k.abc, { dkLen: 32 }), KAT.blake2b256);
  expectHex('blake3', blake3(k.abc), KAT.blake3);
  expectHex('hmac-sha256', hmac(sha256, k.hmacKey, k.hmacMessage), KAT.hmacSha256);
  expectHex('argon2id', argon2(k.password, k.salt, k.argon2.t, k.argon2.mKiB), KAT.argon2id);
}

function cases() {
  const hmacKey = fresh(32);
  const salt = fresh(16);
  const password = argon2Password();
  return [
    ...sized('sha256', (m) => () => sha256(m)),
    ...sized('sha512', (m) => () => sha512(m)),
    ...sized('blake2b-256', (m) => () => blake2b(m, { dkLen: 32 })),
    ...sized('blake3-256', (m) => () => blake3(m)),
    ...sized('hmac-sha256', (m) => () => hmac(sha256, hmacKey, m)),
    single('argon2id', 32, () => argon2(password, salt, ARGON2.t, ARGON2.mKiB)),
  ];
}

/** The @noble/hashes suite. */
export default async function load() {
  return { lib: '@noble/hashes', version: packageVersion('@noble/hashes'), notes: 'pure JavaScript', check, cases };
}
