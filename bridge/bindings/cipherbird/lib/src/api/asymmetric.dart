part of '../cipher_bird.dart';

/// Asymmetric operations.
extension CipherBirdAsymmetric on CipherBird {
  /// Generate an Ed25519 signing keypair.
  KeyPairResult ed25519Keygen() => _keyPair(_asymmetric.ed25519Keygen);

  /// Generate Ed25519 keypair from a 32-byte seed (deterministic).
  KeyPairResult ed25519KeygenFromSeed(Uint8List seed) => _withNativeBytes(
    seed,
    (ps, n) => _keyPair((out) => _asymmetric.ed25519KeygenFromSeed(ps, n, out)),
  );

  /// Sign a message. Returns 64-byte detached signature.
  Uint8List ed25519Sign(Uint8List msg, Uint8List secretKey) => _withNativeAll(
    [msg, secretKey],
    (p) => _buf(
      (out) => _asymmetric.ed25519Sign(
        p[0],
        msg.length,
        p[1],
        secretKey.length,
        out,
      ),
    ),
  );

  /// Verify a detached signature. Returns true if valid.
  bool ed25519Verify(Uint8List msg, Uint8List sig, Uint8List publicKey) =>
      _withNativeAll(
        [msg, sig, publicKey],
        (p) => _verified(
          _asymmetric.ed25519Verify(
            p[0],
            msg.length,
            p[1],
            sig.length,
            p[2],
            publicKey.length,
          ),
        ),
      );

  /// Generate an X25519 key agreement keypair.
  KeyPairResult x25519Keygen() => _keyPair(_asymmetric.x25519Keygen);

  /// Compute X25519 shared secret (32 bytes).
  Uint8List x25519SharedSecret(Uint8List ourSecret, Uint8List theirPublic) =>
      _withNativeAll(
        [ourSecret, theirPublic],
        (p) => _buf(
          (out) => _asymmetric.x25519SharedSecret(
            p[0],
            ourSecret.length,
            p[1],
            theirPublic.length,
            out,
          ),
        ),
      );

  /// Generate a Box keypair (X25519).
  KeyPairResult boxKeygen() => _keyPair(_asymmetric.boxKeygen);
}
