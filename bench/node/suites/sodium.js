/**
 * libsodium-wrappers: libsodium compiled to WebAssembly. The standard build
 * exports no SHA-256, HMAC-SHA-256, Argon2id or AES-256-GCM, so those rows
 * are absent; Argon2id (crypto_pwhash) is only in the -sumo package. Without
 * AES-256-GCM and SHA-256 it can run none of the flow-* workflows.
 */
import sodium from 'libsodium-wrappers';
import { fresh, packageVersion, single, sized } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex, expectSame, expectThrows, expectTrue, tampered } from '../lib/check.js';

const AEADS = [
  ['chacha20poly1305-ietf', 'crypto_aead_chacha20poly1305_ietf', 12],
  ['xchacha20poly1305', 'crypto_aead_xchacha20poly1305_ietf', 24],
];

function check() {
  const m = KAT_INPUT.abc;
  expectHex('sha512', sodium.crypto_hash(m), KAT.sha512);
  expectHex('blake2b-256', sodium.crypto_generichash(32, m), KAT.blake2b256);
  const key = fresh(32);
  for (const [name, prefix, nonceLen] of AEADS) {
    const nonce = fresh(nonceLen);
    const ct = sodium[`${prefix}_encrypt`](m, null, null, nonce, key);
    expectSame(name, sodium[`${prefix}_decrypt`](null, ct, null, nonce, key), m);
    expectThrows(name, () => sodium[`${prefix}_decrypt`](null, tampered(ct), null, nonce, key));
  }
  const ed = sodium.crypto_sign_keypair();
  expectTrue('ed25519', sodium.crypto_sign_verify_detached(sodium.crypto_sign_detached(m, ed.privateKey), m, ed.publicKey));
  const a = sodium.crypto_box_keypair();
  const b = sodium.crypto_box_keypair();
  expectSame('x25519', sodium.crypto_scalarmult(a.privateKey, b.publicKey), sodium.crypto_scalarmult(b.privateKey, a.publicKey));
  for (const kem of ['mlkem768', 'xwing']) {
    const kp = sodium[`crypto_kem_${kem}_keypair`]();
    const enc = sodium[`crypto_kem_${kem}_enc`](kp.publicKey);
    expectSame(kem, sodium[`crypto_kem_${kem}_dec`](enc.ciphertext, kp.privateKey), enc.sharedSecret);
  }
}

function postQuantum() {
  const kem = sodium.crypto_kem_mlkem768_keypair();
  const enc = sodium.crypto_kem_mlkem768_enc(kem.publicKey);
  const xw = sodium.crypto_kem_xwing_keypair();
  return [
    single('mlkem768-keygen', 0, () => sodium.crypto_kem_mlkem768_keypair()),
    single('mlkem768-encaps', 0, () => sodium.crypto_kem_mlkem768_enc(kem.publicKey)),
    single('mlkem768-decaps', 0, () => sodium.crypto_kem_mlkem768_dec(enc.ciphertext, kem.privateKey)),
    single('hybrid-kem-x25519-mlkem768', 0, () => {
      const e = sodium.crypto_kem_xwing_enc(xw.publicKey);
      return sodium.crypto_kem_xwing_dec(e.ciphertext, xw.privateKey);
    }, { notes: 'X-Wing (crypto_kem_xwing)' }),
  ];
}

function cases() {
  const key = fresh(32);
  const m = fresh(64);
  const ed = sodium.crypto_sign_keypair();
  const edSig = sodium.crypto_sign_detached(m, ed.privateKey);
  const xa = sodium.crypto_box_keypair();
  const xb = sodium.crypto_box_keypair();
  const aead = AEADS.flatMap(([op, prefix, nonceLen]) => {
    const nonce = fresh(nonceLen);
    const encrypt = sodium[`${prefix}_encrypt`];
    return sized(op, (msg) => () => encrypt(msg, null, null, nonce, key));
  });
  return [
    ...sized('sha512', (msg) => () => sodium.crypto_hash(msg)),
    ...sized('blake2b-256', (msg) => () => sodium.crypto_generichash(32, msg)),
    ...aead,
    single('ed25519-keygen', 0, () => sodium.crypto_sign_keypair()),
    single('ed25519-sign', 64, () => sodium.crypto_sign_detached(m, ed.privateKey)),
    single('ed25519-verify', 64, () => sodium.crypto_sign_verify_detached(edSig, m, ed.publicKey)),
    single('x25519', 0, () => sodium.crypto_scalarmult(xa.privateKey, xb.publicKey)),
    ...postQuantum(),
  ];
}

/** The libsodium-wrappers suite; waits for the WebAssembly module to load. */
export default async function load() {
  await sodium.ready;
  return {
    lib: 'libsodium-wrappers',
    version: packageVersion('libsodium-wrappers'),
    notes: `WebAssembly build of libsodium ${sodium.SODIUM_VERSION_STRING}`,
    check,
    cases,
  };
}
