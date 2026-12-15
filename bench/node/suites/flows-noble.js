/** The noble packages together as a stack for the flow-* workflows. */
import { gcm } from '@noble/ciphers/aes.js';
import { managedNonce } from '@noble/ciphers/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { packageVersion } from '../lib/cases.js';
import { flowSuite } from '../lib/flow-suite.js';
import { ARGON2 } from './params.js';

const PACKAGES = ['hashes', 'ciphers', 'curves', 'post-quantum'];
const aes = managedNonce(gcm);

function stack() {
  const ed = ed25519.keygen();
  const ec = p256.keygen();
  const kem = xwing.keygen();
  return {
    derive: (password, salt) => argon2id(password, salt, { t: ARGON2.t, m: ARGON2.mKiB, p: ARGON2.p, dkLen: ARGON2.outLen }),
    seal: (key, message) => aes(key).encrypt(message),
    open: (key, sealed) => aes(key).decrypt(sealed),
    sha256: (message) => sha256(message),
    sign: (message) => ed25519.sign(message, ed.secretKey),
    verify: (message, signature) => ed25519.verify(signature, message, ed.publicKey),
    encaps() {
      const { cipherText, sharedSecret } = xwing.encapsulate(kem.publicKey);
      return { ciphertext: cipherText, sharedSecret };
    },
    decaps: (ciphertext) => xwing.decapsulate(ciphertext, kem.secretKey),
    signP256: (message) => p256.sign(message, ec.secretKey),
    verifyP256: (message, signature) => p256.verify(signature, message, ec.publicKey),
  };
}

/** The noble workflows. */
export default async function load() {
  const version = PACKAGES.map((name) => `${name} ${packageVersion(`@noble/${name}`)}`).join(', ');
  const notes = 'pure JavaScript: @noble/hashes, ciphers, curves and post-quantum together; the hybrid KEM is X-Wing';
  return flowSuite('@noble', version, notes, stack());
}
