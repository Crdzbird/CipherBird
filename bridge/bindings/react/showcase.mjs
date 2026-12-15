/**
 * One round trip per capability family through the cipherbird npm package:
 * hashing, symmetric encryption, signatures, key agreement, post-quantum,
 * BLS, the vault and the keyring. Returns a text report, one line per
 * check, and whether every check held.
 */
export function showcase(cb) {
  const lines = [];
  const check = (name, fn) => {
    try {
      const held = fn();
      lines.push(`${held ? 'ok  ' : 'FAIL'} ${name}`);
    } catch (e) {
      lines.push(`FAIL ${name}: ${e.message}`);
    }
  };
  const msg = Buffer.from('CipherBird showcase');

  check('SHA-256 of "abc"', () =>
    cb.sha256(Buffer.from('abc')).toString('hex')
      === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  check('BLAKE3 gives 32 bytes', () => cb.blake3(msg).length === 32);

  const key = cb.randomBytes(32);
  check('XChaCha20-Poly1305 round trip', () => cb.xchacha20Decrypt(cb.xchacha20Encrypt(msg, key), key).equals(msg));
  check('XChaCha20-Poly1305 refuses a flipped byte', () => {
    const ct = cb.xchacha20Encrypt(msg, key);
    ct[ct.length - 1] ^= 1;
    try { cb.xchacha20Decrypt(ct, key); return false; } catch { return true; }
  });

  const ed = cb.ed25519Keygen();
  check('Ed25519 sign and verify', () => cb.ed25519Verify(msg, cb.ed25519Sign(msg, ed.secretKey), ed.publicKey));

  const a = cb.x25519Keygen();
  const b = cb.x25519Keygen();
  check('X25519 both sides agree', () =>
    cb.x25519SharedSecret(a.secretKey, b.publicKey).equals(cb.x25519SharedSecret(b.secretKey, a.publicKey)));

  const kem = cb.mlKemKeygen();
  check('ML-KEM encapsulate and decapsulate agree', () => {
    const enc = cb.mlKemEncapsulate(kem.publicKey);
    return cb.mlKemDecapsulate(enc.ciphertext, kem.secretKey).equals(enc.sharedSecret);
  });
  const dsa = cb.mlDsaKeygen();
  check('ML-DSA sign and verify', () => cb.mlDsaVerify(msg, cb.mlDsaSign(msg, dsa.secretKey), dsa.publicKey));
  const hk = cb.hybridKemKeygen();
  check('Hybrid KEM (X25519 + ML-KEM) agrees', () => {
    const enc = cb.hybridKemEncapsulate(hk.publicKey);
    return cb.hybridKemDecapsulate(enc.ciphertext, hk.secretKey).equals(enc.sharedSecret);
  });

  const bls = cb.blsKeygen();
  check('BLS12-381 sign and verify', () => cb.blsVerify(msg, cb.blsSign(msg, bls.secretKey), bls.publicKey));

  check('Vault seal and open', () => {
    const v = cb.vaultCreate(cb.randomBytes(32), 0);
    try { return cb.vaultOpen(v, cb.vaultSeal(v, msg, 'demo'), 'demo').equals(msg); } finally { cb.vaultFree(v); }
  });

  check('Keyring: a device slot unlocks the master key after a round trip', () => {
    const device = cb.randomBytes(32);
    const kr = cb.keyringCreate();
    let back;
    try {
      cb.keyringAddDeviceSlot(kr, device);
      const master = cb.keyringUnlockWithDevice(kr, device);
      back = cb.keyringDeserialise(cb.keyringSerialise(kr));
      return cb.keyringUnlockWithDevice(back, device).equals(master);
    } finally {
      cb.keyringFree(kr);
      if (back !== undefined) cb.keyringFree(back);
    }
  });

  const failed = lines.filter((l) => l.startsWith('FAIL')).length;
  lines.push('', `${lines.length - failed} passed, ${failed} failed: showcase ${failed === 0 ? 'OK' : 'FAILED'}`);
  return { ok: failed === 0, output: lines.join('\n') };
}
