/** CipherBird through the cipherbird npm package (koffi FFI over the C ABI v4 engine). */
import cb from 'cipherbird';
import { fresh, packageVersion, single, sized } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex, expectSame, expectThrows, expectTrue, tampered } from '../lib/check.js';
import { argon2Password, ARGON2 } from './params.js';

const ML_KEM_768 = 1;
const ML_DSA_65 = 1;
const NONCE_NOTE = 'the engine draws a random nonce per call and returns nonce||ciphertext||tag';

function check() {
  const k = KAT_INPUT;
  expectHex('sha256', cb.sha256(k.abc), KAT.sha256);
  expectHex('sha512', cb.sha512(k.abc), KAT.sha512);
  expectHex('blake2b-256', cb.blake2bKeyed(k.abc, null, 32), KAT.blake2b256);
  expectHex('blake3', cb.blake3(k.abc, 32), KAT.blake3);
  expectHex('hmac-sha256', cb.hmacSha256(k.hmacMessage, k.hmacKey), KAT.hmacSha256);
  expectHex('argon2id', cb.argon2idDerive(k.password, k.salt, 32, k.argon2.t, k.argon2.mKiB * 1024), KAT.argon2id);
  const key = fresh(32);
  for (const [name, enc, dec] of [
    ['xchacha20poly1305', cb.xchacha20Encrypt, cb.xchacha20Decrypt],
    ['aes256gcm', cb.aes256gcmEncrypt, cb.aes256gcmDecrypt],
  ]) {
    const ct = enc(k.abc, key);
    expectSame(name, dec(ct, key), k.abc);
    expectThrows(name, () => dec(tampered(ct), key));
  }
  const ed = cb.ed25519Keygen();
  expectTrue('ed25519', cb.ed25519Verify(k.abc, cb.ed25519Sign(k.abc, ed.secretKey), ed.publicKey));
  const a = cb.x25519Keygen();
  const b = cb.x25519Keygen();
  expectSame('x25519', cb.x25519SharedSecret(a.secretKey, b.publicKey), cb.x25519SharedSecret(b.secretKey, a.publicKey));
  const p = cb.p256GenerateKey();
  expectTrue('p256', cb.p256Verify(p.publicKey, k.abc, cb.p256Sign(p.secretKey, k.abc)));
  const kem = cb.mlKemKeygen(ML_KEM_768);
  const enc = cb.mlKemEncapsulate(kem.publicKey, ML_KEM_768);
  expectSame('ml-kem-768', cb.mlKemDecapsulate(enc.ciphertext, kem.secretKey, ML_KEM_768), enc.sharedSecret);
  const dsa = cb.mlDsaKeygen(ML_DSA_65);
  expectTrue('ml-dsa-65', cb.mlDsaVerify(k.abc, cb.mlDsaSign(k.abc, dsa.secretKey, ML_DSA_65), dsa.publicKey, ML_DSA_65));
  const hy = cb.hybridKemKeygen();
  const hyEnc = cb.hybridKemEncapsulate(hy.publicKey);
  expectSame('hybrid kem', cb.hybridKemDecapsulate(hyEnc.ciphertext, hy.secretKey), hyEnc.sharedSecret);
  const bls = cb.blsKeygen();
  expectTrue('bls12-381', cb.blsVerify(k.abc, cb.blsSign(k.abc, bls.secretKey), bls.publicKey));
  const secp = cb.secp256k1Keygen();
  const digest = fresh(32);
  const secpSig = cb.secp256k1Sign(digest, secp.secretKey);
  expectTrue('secp256k1', cb.secp256k1Verify(digest, secpSig.subarray(0, 64), secp.publicKey));
  expectTrue('aes256gcm hardware', cb.aes256gcmAvailable());
}

function signatures() {
  const m = fresh(64);
  const ed = cb.ed25519Keygen();
  const edSig = cb.ed25519Sign(m, ed.secretKey);
  const xa = cb.x25519Keygen();
  const xb = cb.x25519Keygen();
  const p = cb.p256GenerateKey();
  const pSig = cb.p256Sign(p.secretKey, m);
  const secp = cb.secp256k1Keygen();
  const digest = fresh(32);
  const bls = cb.blsKeygen();
  const blsSig = cb.blsSign(m, bls.secretKey);
  return [
    single('ed25519-keygen', 0, () => cb.ed25519Keygen()),
    single('ed25519-sign', 64, () => cb.ed25519Sign(m, ed.secretKey)),
    single('ed25519-verify', 64, () => cb.ed25519Verify(m, edSig, ed.publicKey)),
    single('x25519', 0, () => cb.x25519SharedSecret(xa.secretKey, xb.publicKey)),
    single('p256-sign', 64, () => cb.p256Sign(p.secretKey, m), { notes: 'RFC 6979 deterministic nonce' }),
    single('p256-verify', 64, () => cb.p256Verify(p.publicKey, m, pSig)),
    single('secp256k1-sign', 32, () => cb.secp256k1Sign(digest, secp.secretKey), { notes: 'RFC 6979, low-S, 65-byte recoverable signature' }),
    single('bls12381-sign', 64, () => cb.blsSign(m, bls.secretKey), { notes: 'blst, min-pk basic scheme' }),
    single('bls12381-verify', 64, () => cb.blsVerify(m, blsSig, bls.publicKey), { notes: 'blst, min-pk basic scheme' }),
  ];
}

function postQuantum() {
  const m = fresh(64);
  const kem = cb.mlKemKeygen(ML_KEM_768);
  const enc = cb.mlKemEncapsulate(kem.publicKey, ML_KEM_768);
  const dsa = cb.mlDsaKeygen(ML_DSA_65);
  const dsaSig = cb.mlDsaSign(m, dsa.secretKey, ML_DSA_65);
  const hy = cb.hybridKemKeygen();
  return [
    single('mlkem768-keygen', 0, () => cb.mlKemKeygen(ML_KEM_768)),
    single('mlkem768-encaps', 0, () => cb.mlKemEncapsulate(kem.publicKey, ML_KEM_768)),
    single('mlkem768-decaps', 0, () => cb.mlKemDecapsulate(enc.ciphertext, kem.secretKey, ML_KEM_768)),
    single('mldsa65-keygen', 0, () => cb.mlDsaKeygen(ML_DSA_65)),
    single('mldsa65-sign', 64, () => cb.mlDsaSign(m, dsa.secretKey, ML_DSA_65)),
    single('mldsa65-verify', 64, () => cb.mlDsaVerify(m, dsaSig, dsa.publicKey, ML_DSA_65)),
    single('hybrid-kem-x25519-mlkem768', 0, () => {
      const e = cb.hybridKemEncapsulate(hy.publicKey);
      return cb.hybridKemDecapsulate(e.ciphertext, hy.secretKey);
    }, { notes: 'CipherBird hybrid combiner (not X-Wing)' }),
  ];
}

function symmetric() {
  const key = fresh(32);
  const hmacKey = fresh(32);
  const salt = fresh(16);
  const password = argon2Password();
  return [
    ...sized('sha256', (m) => () => cb.sha256(m)),
    ...sized('sha512', (m) => () => cb.sha512(m)),
    ...sized('blake2b-256', (m) => () => cb.blake2bKeyed(m, null, 32)),
    ...sized('blake3-256', (m) => () => cb.blake3(m, 32)),
    ...sized('hmac-sha256', (m) => () => cb.hmacSha256(m, hmacKey)),
    ...sized('xchacha20poly1305', (m) => () => cb.xchacha20Encrypt(m, key), { notes: NONCE_NOTE }),
    ...sized('aes256gcm', (m) => () => cb.aes256gcmEncrypt(m, key), { notes: NONCE_NOTE }),
    ...sized('aes256gcm-open', (m) => {
      const ct = cb.aes256gcmEncrypt(m, key);
      return () => cb.aes256gcmDecrypt(ct, key);
    }, { notes: 'input is nonce||ciphertext||tag' }),
    single('argon2id', 32, () => cb.argon2idDerive(password, salt, 32, ARGON2.t, ARGON2.mKiB * 1024)),
  ];
}

/** The cipherbird suite: its correctness checks and every case it can run. */
export default async function load() {
  return {
    lib: 'cipherbird',
    version: packageVersion('cipherbird'),
    notes: `engine ${cb.version()} through koffi FFI`,
    check,
    cases: () => [...symmetric(), ...signatures(), ...postQuantum()],
  };
}
