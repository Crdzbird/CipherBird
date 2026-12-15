/** node:crypto as a stack for the flow-* workflows. */
import crypto from 'node:crypto';
import { flowSuite } from '../lib/flow-suite.js';
import { ARGON2 } from './params.js';

const NONCE = 12;
const TAG = 16;
const X25519_PUBLIC = 32;
const GCM = 'aes-256-gcm';
const P1363 = 'ieee-p1363';

function seal(key, message) {
  const nonce = crypto.randomBytes(NONCE);
  const cipher = crypto.createCipheriv(GCM, key, nonce, { authTagLength: TAG });
  return Buffer.concat([nonce, cipher.update(message), cipher.final(), cipher.getAuthTag()]);
}

function open(key, sealed) {
  const end = sealed.length - TAG;
  const decipher = crypto.createDecipheriv(GCM, key, sealed.subarray(0, NONCE), { authTagLength: TAG });
  decipher.setAuthTag(sealed.subarray(end));
  const message = decipher.update(sealed.subarray(NONCE, end));
  decipher.final();
  return message;
}

/** 32 bytes with HKDF-SHA256 from the ML-KEM and the X25519 secret. */
const combine = (pq, classical) => Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([pq, classical]), '', '', 32));

/** X25519 with a fresh key next to ML-KEM-768: node:crypto has no hybrid KEM. */
function hybridKem() {
  const x = crypto.generateKeyPairSync('x25519');
  const ml = crypto.generateKeyPairSync('ml-kem-768');
  return {
    encaps() {
      const eph = crypto.generateKeyPairSync('x25519');
      const classical = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: x.publicKey });
      const pq = crypto.encapsulate(ml.publicKey);
      return {
        ciphertext: Buffer.concat([eph.publicKey.export({ format: 'raw-public' }), pq.ciphertext]),
        sharedSecret: combine(pq.sharedKey, classical),
      };
    },
    decaps(ciphertext) {
      const eph = crypto.createPublicKey({
        key: ciphertext.subarray(0, X25519_PUBLIC), format: 'raw-public', asymmetricKeyType: 'x25519',
      });
      const classical = crypto.diffieHellman({ privateKey: x.privateKey, publicKey: eph });
      return combine(crypto.decapsulate(ml.privateKey, ciphertext.subarray(X25519_PUBLIC)), classical);
    },
  };
}

function stack() {
  const ed = crypto.generateKeyPairSync('ed25519');
  const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    derive: (password, salt) => crypto.argon2Sync('argon2id', {
      message: password, nonce: salt, parallelism: ARGON2.p, tagLength: ARGON2.outLen, memory: ARGON2.mKiB, passes: ARGON2.t,
    }),
    seal,
    open,
    sha256: (message) => crypto.hash('sha256', message, 'buffer'),
    sign: (message) => crypto.sign(null, message, ed.privateKey),
    verify: (message, signature) => crypto.verify(null, message, ed.publicKey, signature),
    ...hybridKem(),
    signP256: (message) => crypto.sign('sha256', message, { key: p256.privateKey, dsaEncoding: P1363 }),
    verifyP256: (message, signature) => crypto.verify('sha256', message, { key: p256.publicKey, dsaEncoding: P1363 }, signature),
  };
}

/** The node:crypto workflows. */
export default async function load() {
  const notes = `OpenSSL ${process.versions.openssl}; signing keys are KeyObjects; `
    + 'the hybrid KEM is X25519 with a fresh key and ML-KEM-768, combined with HKDF-SHA256';
  return flowSuite('node:crypto', process.versions.node, notes, stack());
}
