part of '../../cipher_bird.dart';

/// X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) on CipherBird.
extension CipherBirdXWing on CipherBird {
  /// Fresh X-Wing key pair: public key 1216 bytes, secret key the 32-byte seed.
  KeyPairResult xwingKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_xwing_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// The X-Wing key pair a 32-byte seed expands to. Throws [ArgumentError]
  /// for any other seed length, and [StateError] when the engine was built
  /// without X-Wing.
  KeyPairResult xwingKeypairFromSeed(Uint8List seed) {
    if (seed.length != 32) {
      throw ArgumentError('X-Wing seed must be 32 bytes, got ${seed.length}');
    }
    try {
      return _requireKeyPair(
        _withNativeBytes(
          seed,
          (sp, n) => _keyPair(
            (out) => _bind(
              'cipherbird_xwing_keypair_from_seed',
              (l, s) =>
                  l.lookupFunction<
                    Int32 Function(
                      Pointer<Uint8>,
                      Size,
                      Pointer<CipherBirdKeyPair>,
                    ),
                    int Function(
                      Pointer<Uint8>,
                      int,
                      Pointer<CipherBirdKeyPair>,
                    )
                  >(s),
            )(sp, n, out),
          ),
        ),
        'X-Wing',
      );
    } on CipherBirdException catch (e) {
      if (e.status == CipherBirdStatus.unavailable) {
        throw StateError('X-Wing key derivation is not available: $e');
      }
      rethrow;
    }
  }

  /// Recover the shared secret from a ciphertext with the 32-byte seed.
  Uint8List xwingDecapsulate(Uint8List ciphertext, Uint8List secretKey) =>
      _withNativeAll(
        [ciphertext, secretKey],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_xwing_decapsulate',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(p[0], ciphertext.length, p[1], secretKey.length, out),
        ),
      );
}
