/** Turns a stack (lib/flows.js) into a suite: its checks and the flow-* cases. */
import { argon2Password } from '../suites/params.js';
import { fresh, single } from './cases.js';
import { KAT, KAT_INPUT, expectHex, expectSame, expectThrows, expectTrue, tampered } from './check.js';
import { CHUNK, LEAF, LEAVES, encryptedBackup, merkleRoot, passwordFile, pqMessage, signedMessage, tokenEs256 } from './flows.js';

const KIB = 1024;
const MIB = 1048576;

function checkSignature(name, sign, verify) {
  const m = fresh(256);
  const signature = sign(m);
  expectTrue(name, verify(m, signature));
  expectTrue(`${name} tampered`, !verify(tampered(m), signature));
}

function checkParts(s) {
  const k = KAT_INPUT;
  expectHex('flow argon2id', s.derive(k.password, k.salt), KAT.flowArgon2id);
  expectHex('flow sha256', s.sha256(k.abc), KAT.sha256);
  const key = fresh(32);
  const sealed = s.seal(key, k.abc);
  expectTrue('flow seal size', sealed.length === 12 + k.abc.length + 16);
  expectSame('flow open', s.open(key, sealed), k.abc);
  expectThrows('flow open', () => s.open(key, tampered(sealed)));
  expectTrue('flow nonce is fresh', !Buffer.from(sealed).equals(s.seal(key, k.abc)));
  checkSignature('flow ed25519', s.sign, s.verify);
  checkSignature('flow p256', s.signP256, s.verifyP256);
  const a = s.encaps();
  expectTrue('flow kem secret size', a.sharedSecret.length === 32);
  expectSame('flow kem', s.decaps(a.ciphertext), a.sharedSecret);
  expectTrue('flow kem secret is fresh', !Buffer.from(a.sharedSecret).equals(s.encaps().sharedSecret));
}

function check(s) {
  checkParts(s);
  const key = fresh(32);
  const message = fresh(KIB);
  expectSame('flow-signed-message', signedMessage(s, key, message), message);
  expectSame('flow-pq-message', pqMessage(s, message), message);
  expectSame('flow-password-file', passwordFile(s, argon2Password(), fresh(16), message), message);
  const data = fresh(3 * CHUNK);
  expectSame('flow-encrypted-backup', encryptedBackup(s, key, data), data);
  expectHex('flow-merkle-tree', merkleRoot(s, Buffer.alloc(LEAVES * LEAF)), KAT.merkleZeroRoot);
}

function cases(s) {
  const key = fresh(32);
  const message = fresh(KIB);
  const password = argon2Password();
  const salt = fresh(16);
  const file = fresh(MIB);
  const data = fresh(16 * MIB);
  const leaves = fresh(LEAVES * LEAF);
  const token = fresh(256);
  return [
    single('flow-password-file', MIB, () => passwordFile(s, password, salt, file)),
    single('flow-signed-message', KIB, () => signedMessage(s, key, message)),
    single('flow-pq-message', KIB, () => pqMessage(s, message)),
    single('flow-encrypted-backup', 16 * MIB, () => encryptedBackup(s, key, data)),
    single('flow-merkle-tree', LEAVES * LEAF, () => merkleRoot(s, leaves)),
    single('flow-token-es256', 256, () => tokenEs256(s, token)),
  ];
}

/** The suite of one stack. */
export function flowSuite(lib, version, notes, stack) {
  return { lib, version, notes, check: () => check(stack), cases: () => cases(stack) };
}
