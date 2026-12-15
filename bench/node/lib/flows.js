/**
 * The flow-* workflows of bench/README.md, written once over a stack: an
 * object with the same functions for every library, so each library does the
 * same work in the same order.
 *
 *     derive(password, salt)  32 bytes from Argon2id with the README parameters
 *     seal(key, message)      nonce || ciphertext || tag, with a fresh random nonce
 *     open(key, sealed)       the message; throws when the tag is wrong
 *     sha256(message)         32 bytes
 *     sign(message), verify(message, signature)          Ed25519
 *     encaps(), decaps(ciphertext)                       the hybrid KEM
 *     signP256(message), verifyP256(message, signature)  ECDSA with SHA-256
 */
import { expectTrue } from './check.js';

export const LEAVES = 1024;
export const LEAF = 64;
export const CHUNK = 65536;

/** Derive a key from a password, encrypt the file; derive again and decrypt. */
export function passwordFile(s, password, salt, file) {
  const sealed = s.seal(s.derive(password, salt), file);
  const back = s.open(s.derive(password, salt), sealed);
  expectTrue('flow-password-file', back.length === file.length);
  return back;
}

/** Encrypt and sign a message; verify and decrypt it. */
export function signedMessage(s, key, message) {
  const sealed = s.seal(key, message);
  const signature = s.sign(sealed);
  expectTrue('flow-signed-message', s.verify(sealed, signature));
  return s.open(key, sealed);
}

/** The same message under a fresh key from a hybrid post-quantum KEM. */
export function pqMessage(s, message) {
  const { ciphertext, sharedSecret } = s.encaps();
  const sealed = s.seal(sharedSecret, message);
  const signature = s.sign(sealed);
  expectTrue('flow-pq-message verifies', s.verify(sealed, signature));
  const back = s.open(s.decaps(ciphertext), sealed);
  expectTrue('flow-pq-message opens', back.length === message.length);
  return back;
}

/** Encrypt in chunks, hash and sign the result; then check and restore it. */
export function encryptedBackup(s, key, data) {
  const sealed = [];
  for (let i = 0; i < data.length; i += CHUNK) sealed.push(s.seal(key, data.subarray(i, i + CHUNK)));
  const archive = Buffer.concat(sealed);
  const signature = s.sign(s.sha256(archive));
  expectTrue('flow-encrypted-backup', s.verify(s.sha256(archive), signature));
  const size = archive.length / sealed.length;
  const opened = [];
  for (let i = 0; i < archive.length; i += size) opened.push(s.open(key, archive.subarray(i, i + size)));
  const restored = Buffer.concat(opened);
  expectTrue('flow-encrypted-backup restores', restored.length === data.length);
  return restored;
}

/** The digests of every `step` bytes of `level`, one after the other. */
function hashLevel(s, level, step) {
  const next = Buffer.allocUnsafe(level.length / step * 32);
  for (let i = 0, at = 0; i < level.length; i += step, at += 32) next.set(s.sha256(level.subarray(i, i + step)), at);
  return next;
}

/** The root of a binary SHA-256 tree. */
export function merkleRoot(s, leaves) {
  let level = hashLevel(s, leaves, LEAF);
  while (level.length > 32) level = hashLevel(s, level, 64);
  return level;
}

/** Sign a token and verify it. */
export function tokenEs256(s, token) {
  const signature = s.signP256(token);
  expectTrue('flow-token-es256', s.verifyP256(token, signature));
  return signature;
}
