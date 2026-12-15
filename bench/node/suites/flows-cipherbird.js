/** CipherBird's npm package as a stack for the flow-* workflows. */
import cb from 'cipherbird';
import { packageVersion } from '../lib/cases.js';
import { flowSuite } from '../lib/flow-suite.js';
import { ARGON2 } from './params.js';

function stack() {
  const ed = cb.ed25519Keygen();
  const p256 = cb.p256GenerateKey();
  const kem = cb.hybridKemKeygen();
  return {
    derive: (password, salt) => cb.argon2idDerive(password, salt, ARGON2.outLen, ARGON2.t, ARGON2.mKiB * 1024),
    seal: (key, message) => cb.aes256gcmEncrypt(message, key),
    open: (key, sealed) => cb.aes256gcmDecrypt(sealed, key),
    sha256: (message) => cb.sha256(message),
    sign: (message) => cb.ed25519Sign(message, ed.secretKey),
    verify: (message, signature) => cb.ed25519Verify(message, signature, ed.publicKey),
    encaps: () => cb.hybridKemEncapsulate(kem.publicKey),
    decaps: (ciphertext) => cb.hybridKemDecapsulate(ciphertext, kem.secretKey),
    signP256: (message) => cb.p256Sign(p256.secretKey, message),
    verifyP256: (message, signature) => cb.p256Verify(p256.publicKey, message, signature),
  };
}

/** The cipherbird workflows. */
export default async function load() {
  const notes = `engine ${cb.version()} through koffi FFI; the hybrid KEM is CipherBird's own (X25519 and ML-KEM-768, not X-Wing)`;
  return flowSuite('cipherbird', packageVersion('cipherbird'), notes, stack());
}
