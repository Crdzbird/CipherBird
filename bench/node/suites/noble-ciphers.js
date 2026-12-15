/** @noble/ciphers: ChaCha20-Poly1305, XChaCha20-Poly1305 and AES-256-GCM in pure JavaScript. */
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { fresh, packageVersion, sized } from '../lib/cases.js';
import { KAT_INPUT, expectSame, expectThrows, tampered } from '../lib/check.js';

const AEADS = [
  ['chacha20poly1305-ietf', chacha20poly1305, 12],
  ['xchacha20poly1305', xchacha20poly1305, 24],
  ['aes256gcm', gcm, 12],
];

function check() {
  const key = fresh(32);
  for (const [name, aead, nonceLen] of AEADS) {
    const nonce = fresh(nonceLen);
    const ct = aead(key, nonce).encrypt(KAT_INPUT.abc);
    expectSame(name, aead(key, nonce).decrypt(ct), KAT_INPUT.abc);
    expectThrows(name, () => aead(key, nonce).decrypt(tampered(ct)));
  }
}

function cases() {
  const key = fresh(32);
  const notes = 'a cipher object made per call: the API allows one encrypt per key and nonce';
  const encrypt = AEADS.flatMap(([op, aead, nonceLen]) => {
    const nonce = fresh(nonceLen);
    return sized(op, (m) => () => aead(key, nonce).encrypt(m), { notes });
  });
  const nonce = fresh(12);
  const open = sized('aes256gcm-open', (m) => {
    const ct = gcm(key, nonce).encrypt(m);
    return () => gcm(key, nonce).decrypt(ct);
  }, { notes });
  return [...encrypt, ...open];
}

/** The @noble/ciphers suite. */
export default async function load() {
  return { lib: '@noble/ciphers', version: packageVersion('@noble/ciphers'), notes: 'pure JavaScript', check, cases };
}
