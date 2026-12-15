/** @noble/curves: Ed25519, X25519, P-256, secp256k1 and BLS12-381 in pure JavaScript. */
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { fresh, packageVersion, single } from '../lib/cases.js';
import { KAT_INPUT, expectSame, expectTrue } from '../lib/check.js';

const bls = bls12_381.longSignatures;
const blsSign = (m, sk) => bls.Signature.toBytes(bls.sign(bls.hash(m), sk));
const blsVerify = (m, sig, pk) => bls.verify(sig, bls.hash(m), pk);
const RECOVERED = { prehash: false, format: 'recovered' };

function check() {
  const m = KAT_INPUT.abc;
  const ed = ed25519.keygen();
  expectTrue('ed25519', ed25519.verify(ed25519.sign(m, ed.secretKey), m, ed.publicKey));
  const a = x25519.keygen();
  const b = x25519.keygen();
  expectSame('x25519', x25519.getSharedSecret(a.secretKey, b.publicKey), x25519.getSharedSecret(b.secretKey, a.publicKey));
  const p = p256.keygen();
  expectTrue('p256', p256.verify(p256.sign(m, p.secretKey), m, p.publicKey));
  const s = secp256k1.keygen();
  const digest = fresh(32);
  expectTrue('secp256k1', secp256k1.verify(secp256k1.sign(digest, s.secretKey, RECOVERED), digest, s.publicKey, RECOVERED));
  const kp = bls.keygen();
  expectTrue('bls12-381', blsVerify(m, blsSign(m, kp.secretKey), kp.publicKey));
}

function cases() {
  const m = fresh(64);
  const ed = ed25519.keygen();
  const edSig = ed25519.sign(m, ed.secretKey);
  const xa = x25519.keygen();
  const xb = x25519.keygen();
  const p = p256.keygen();
  const pSig = p256.sign(m, p.secretKey);
  const s = secp256k1.keygen();
  const digest = fresh(32);
  const kp = bls.keygen();
  const blsSig = blsSign(m, kp.secretKey);
  const blsNotes = { notes: 'longSignatures (min-pk), hash to G2 included' };
  return [
    single('ed25519-keygen', 0, () => ed25519.keygen()),
    single('ed25519-sign', 64, () => ed25519.sign(m, ed.secretKey)),
    single('ed25519-verify', 64, () => ed25519.verify(edSig, m, ed.publicKey)),
    single('x25519', 0, () => x25519.getSharedSecret(xa.secretKey, xb.publicKey)),
    single('p256-sign', 64, () => p256.sign(m, p.secretKey), { notes: 'RFC 6979 deterministic nonce' }),
    single('p256-verify', 64, () => p256.verify(pSig, m, p.publicKey)),
    single('secp256k1-sign', 32, () => secp256k1.sign(digest, s.secretKey, RECOVERED), { notes: 'RFC 6979, low-S, 65-byte recoverable signature' }),
    single('bls12381-sign', 64, () => blsSign(m, kp.secretKey), blsNotes),
    single('bls12381-verify', 64, () => blsVerify(m, blsSig, kp.publicKey), blsNotes),
  ];
}

/** The @noble/curves suite. */
export default async function load() {
  return { lib: '@noble/curves', version: packageVersion('@noble/curves'), notes: 'pure JavaScript', check, cases };
}
