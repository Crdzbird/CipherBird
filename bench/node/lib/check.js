/**
 * Correctness checks run before anything is timed. Every check throws on
 * failure, so a library that is wrong on this machine aborts the run.
 */

/**
 * Known answers: the hashes of "abc", HMAC-SHA-256 test case 6 of RFC 4231
 * (CipherBird refuses keys under 32 bytes), and Argon2id. flowArgon2id is the
 * same password and salt with the parameters of bench/README.md;
 * merkleZeroRoot is the SHA-256 tree root of 1024 leaves of 64 zero bytes.
 */
export const KAT = {
  sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  sha512: 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
    + '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  blake2b256: 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319',
  blake3: '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85',
  hmacSha256: '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
  argon2id: 'f663220e2d954b93588ebcbcdbe308ae6b2dbb62d317b6d6feff63535b6e3a6e',
  flowArgon2id: '7664ad4ba1a3c999fcdd0991ffc2270f78302d2383233db5e7befc85d1bb1819',
  merkleZeroRoot: '6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220',
};

/** Inputs of the known answers. Argon2id: t=3, m=1024 KiB, p=1, 32 bytes. */
export const KAT_INPUT = {
  abc: Buffer.from('abc'),
  hmacKey: Buffer.alloc(131, 0xaa),
  hmacMessage: Buffer.from('Test Using Larger Than Block-Size Key - Hash Key First'),
  password: Buffer.from('password'),
  salt: Buffer.from('somesaltsomesalt'),
  argon2: { t: 3, mKiB: 1024 },
};

const hex = (bytes) => Buffer.from(bytes).toString('hex');

/** Throws unless `got` is the known answer `want` (hex). */
export function expectHex(label, got, want) {
  if (hex(got) !== want) throw new Error(`${label}: got ${hex(got)}, want ${want}`);
}

/** Throws unless the two byte strings are equal. */
export function expectSame(label, a, b) {
  if (hex(a) !== hex(b)) throw new Error(`${label}: the two sides differ`);
}

/** Throws unless `ok` is true. */
export function expectTrue(label, ok) {
  if (ok !== true) throw new Error(`${label}: check failed`);
}

/** Throws unless `fn` throws, as a tampered ciphertext or signature must. */
export function expectThrows(label, fn) {
  let threw = false;
  try {
    fn();
  } catch {
    threw = true;
  }
  if (!threw) throw new Error(`${label}: accepted a tampered input`);
}

/** A copy of `bytes` with its last bit flipped. */
export function tampered(bytes) {
  const copy = Buffer.from(bytes);
  copy[copy.length - 1] ^= 1;
  return copy;
}
