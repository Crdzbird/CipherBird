/** @noble/post-quantum: ML-KEM-768, ML-DSA-65 and X-Wing in pure JavaScript. */
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { fresh, packageVersion, single } from '../lib/cases.js';
import { KAT_INPUT, expectSame, expectTrue } from '../lib/check.js';

function agree(label, kem) {
  const kp = kem.keygen();
  const enc = kem.encapsulate(kp.publicKey);
  expectSame(label, kem.decapsulate(enc.cipherText, kp.secretKey), enc.sharedSecret);
}

function check() {
  agree('ml-kem-768', ml_kem768);
  agree('x-wing', ml_kem768_x25519);
  const dsa = ml_dsa65.keygen();
  expectTrue('ml-dsa-65', ml_dsa65.verify(ml_dsa65.sign(KAT_INPUT.abc, dsa.secretKey), KAT_INPUT.abc, dsa.publicKey));
}

function cases() {
  const m = fresh(64);
  const kem = ml_kem768.keygen();
  const enc = ml_kem768.encapsulate(kem.publicKey);
  const dsa = ml_dsa65.keygen();
  const dsaSig = ml_dsa65.sign(m, dsa.secretKey);
  const xw = ml_kem768_x25519.keygen();
  return [
    single('mlkem768-keygen', 0, () => ml_kem768.keygen()),
    single('mlkem768-encaps', 0, () => ml_kem768.encapsulate(kem.publicKey)),
    single('mlkem768-decaps', 0, () => ml_kem768.decapsulate(enc.cipherText, kem.secretKey)),
    single('mldsa65-keygen', 0, () => ml_dsa65.keygen()),
    single('mldsa65-sign', 64, () => ml_dsa65.sign(m, dsa.secretKey)),
    single('mldsa65-verify', 64, () => ml_dsa65.verify(dsaSig, m, dsa.publicKey)),
    single('hybrid-kem-x25519-mlkem768', 0, () => {
      const e = ml_kem768_x25519.encapsulate(xw.publicKey);
      return ml_kem768_x25519.decapsulate(e.cipherText, xw.secretKey);
    }, { notes: 'X-Wing (ml_kem768_x25519)' }),
  ];
}

/** The @noble/post-quantum suite. */
export default async function load() {
  return {
    lib: '@noble/post-quantum', version: packageVersion('@noble/post-quantum'), notes: 'pure JavaScript', check, cases,
  };
}
