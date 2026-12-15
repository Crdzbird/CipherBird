/** hash-wasm: BLAKE3 and Argon2id compiled to WebAssembly. */
import { argon2id, createBLAKE3 } from 'hash-wasm';
import { fresh, packageVersion, single, sized } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex } from '../lib/check.js';
import { ARGON2, argon2Password } from './params.js';

const argon2 = (password, salt, t, mKiB) => argon2id({
  password, salt, parallelism: ARGON2.p, iterations: t, memorySize: mKiB, hashLength: ARGON2.outLen, outputType: 'binary',
});

/** The hash-wasm suite. BLAKE3 reuses one hasher; Argon2id is Promise-only. */
export default async function load() {
  const hasher = await createBLAKE3();
  const blake3 = (m) => hasher.init().update(m).digest('binary');
  async function check() {
    const k = KAT_INPUT;
    expectHex('blake3', blake3(k.abc), KAT.blake3);
    expectHex('argon2id', await argon2(k.password, k.salt, k.argon2.t, k.argon2.mKiB), KAT.argon2id);
  }
  function cases() {
    const salt = fresh(16);
    const password = argon2Password();
    return [
      ...sized('blake3-256', (m) => () => blake3(m), { notes: 'one reused hasher, synchronous' }),
      single('argon2id', 32, () => argon2(password, salt, ARGON2.t, ARGON2.mKiB),
        { async: true, notes: 'Promise-only API, awaited' }),
    ];
  }
  return { lib: 'hash-wasm', version: packageVersion('hash-wasm'), notes: 'WebAssembly', check, cases };
}
