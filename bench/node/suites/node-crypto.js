/** node:crypto, the OpenSSL build bundled with Node.js. */
import crypto from 'node:crypto';
import { fresh, single, sized } from '../lib/cases.js';
import { KAT, KAT_INPUT, expectHex, expectSame, expectThrows, expectTrue, tampered } from '../lib/check.js';
import { ARGON2, argon2Password } from './params.js';

const P1363 = 'ieee-p1363';

function seal(cipher, key, nonce, m) {
  const c = crypto.createCipheriv(cipher, key, nonce, { authTagLength: 16 });
  const ct = c.update(m);
  c.final();
  return [ct, c.getAuthTag()];
}

function open(cipher, key, nonce, [ct, tag]) {
  const d = crypto.createDecipheriv(cipher, key, nonce, { authTagLength: 16 });
  d.setAuthTag(tag);
  const pt = d.update(ct);
  d.final();
  return pt;
}

const argon2 = (password, nonce, t, mKiB) => crypto.argon2Sync('argon2id', {
  message: password, nonce, parallelism: ARGON2.p, tagLength: ARGON2.outLen, memory: mKiB, passes: t,
});

function check() {
  const k = KAT_INPUT;
  expectHex('sha256', crypto.hash('sha256', k.abc, 'buffer'), KAT.sha256);
  expectHex('sha512', crypto.hash('sha512', k.abc, 'buffer'), KAT.sha512);
  expectHex('hmac-sha256', crypto.createHmac('sha256', k.hmacKey).update(k.hmacMessage).digest(), KAT.hmacSha256);
  expectHex('argon2id', argon2(k.password, k.salt, k.argon2.t, k.argon2.mKiB), KAT.argon2id);
  const key = fresh(32);
  const nonce = fresh(12);
  for (const cipher of ['chacha20-poly1305', 'aes-256-gcm']) {
    const [ct, tag] = seal(cipher, key, nonce, k.abc);
    expectSame(cipher, open(cipher, key, nonce, [ct, tag]), k.abc);
    expectThrows(cipher, () => open(cipher, key, nonce, [ct, tampered(tag)]));
  }
  const ed = crypto.generateKeyPairSync('ed25519');
  expectTrue('ed25519', crypto.verify(null, k.abc, ed.publicKey, crypto.sign(null, k.abc, ed.privateKey)));
  const a = crypto.generateKeyPairSync('x25519');
  const b = crypto.generateKeyPairSync('x25519');
  expectSame('x25519', crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }),
    crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey }));
  const p = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pSig = crypto.sign('sha256', k.abc, { key: p.privateKey, dsaEncoding: P1363 });
  expectTrue('p256', crypto.verify('sha256', k.abc, { key: p.publicKey, dsaEncoding: P1363 }, pSig));
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const enc = crypto.encapsulate(kem.publicKey);
  expectSame('ml-kem-768', crypto.decapsulate(kem.privateKey, enc.ciphertext), enc.sharedKey);
  const dsa = crypto.generateKeyPairSync('ml-dsa-65');
  expectTrue('ml-dsa-65', crypto.verify(null, k.abc, dsa.publicKey, crypto.sign(null, k.abc, dsa.privateKey)));
}

function symmetric() {
  const key = fresh(32);
  const nonce = fresh(12);
  const hmacKey = fresh(32);
  const salt = fresh(16);
  const password = argon2Password();
  return [
    ...sized('sha256', (m) => () => crypto.hash('sha256', m, 'buffer')),
    ...sized('sha512', (m) => () => crypto.hash('sha512', m, 'buffer')),
    ...sized('hmac-sha256', (m) => () => crypto.createHmac('sha256', hmacKey).update(m).digest()),
    ...sized('chacha20poly1305-ietf', (m) => () => seal('chacha20-poly1305', key, nonce, m)),
    ...sized('aes256gcm', (m) => () => seal('aes-256-gcm', key, nonce, m), { notes: 'hardware AES' }),
    ...sized('aes256gcm-open', (m) => {
      const sealed = seal('aes-256-gcm', key, nonce, m);
      return () => open('aes-256-gcm', key, nonce, sealed);
    }, { notes: 'hardware AES' }),
    single('argon2id', 32, () => argon2(password, salt, ARGON2.t, ARGON2.mKiB)),
  ];
}

function asymmetric() {
  const m = fresh(64);
  const ed = crypto.generateKeyPairSync('ed25519');
  const edSig = crypto.sign(null, m, ed.privateKey);
  const xa = crypto.generateKeyPairSync('x25519');
  const xb = crypto.generateKeyPairSync('x25519');
  const p = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pSig = crypto.sign('sha256', m, { key: p.privateKey, dsaEncoding: P1363 });
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const enc = crypto.encapsulate(kem.publicKey);
  const dsa = crypto.generateKeyPairSync('ml-dsa-65');
  const dsaSig = crypto.sign(null, m, dsa.privateKey);
  const keyObjects = { notes: 'keys are KeyObjects, nothing exported to bytes' };
  return [
    single('ed25519-keygen', 0, () => crypto.generateKeyPairSync('ed25519'), keyObjects),
    single('ed25519-sign', 64, () => crypto.sign(null, m, ed.privateKey)),
    single('ed25519-verify', 64, () => crypto.verify(null, m, ed.publicKey, edSig)),
    single('x25519', 0, () => crypto.diffieHellman({ privateKey: xa.privateKey, publicKey: xb.publicKey })),
    single('p256-sign', 64, () => crypto.sign('sha256', m, { key: p.privateKey, dsaEncoding: P1363 }),
      { notes: 'random nonce' }),
    single('p256-verify', 64, () => crypto.verify('sha256', m, { key: p.publicKey, dsaEncoding: P1363 }, pSig)),
    single('mlkem768-keygen', 0, () => crypto.generateKeyPairSync('ml-kem-768'), keyObjects),
    single('mlkem768-encaps', 0, () => crypto.encapsulate(kem.publicKey)),
    single('mlkem768-decaps', 0, () => crypto.decapsulate(kem.privateKey, enc.ciphertext)),
    single('mldsa65-keygen', 0, () => crypto.generateKeyPairSync('ml-dsa-65'), keyObjects),
    single('mldsa65-sign', 64, () => crypto.sign(null, m, dsa.privateKey)),
    single('mldsa65-verify', 64, () => crypto.verify(null, m, dsa.publicKey, dsaSig)),
  ];
}

/** The node:crypto suite. */
export default async function load() {
  return {
    lib: 'node:crypto',
    version: process.versions.node,
    notes: `OpenSSL ${process.versions.openssl}`,
    check,
    cases: () => [...symmetric(), ...asymmetric()],
  };
}
