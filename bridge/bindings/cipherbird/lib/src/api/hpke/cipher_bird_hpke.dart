part of '../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpke on CipherBird {
  /// Fresh X25519 key pair for HPKE.
  KeyPairResult hpkeKeygen() => _extractKeyPair(
    _bind(
      'cipherbird_hpke_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(),
            CipherBirdKeyPair Function()
          >(s),
    )(),
  );

  /// Deterministic DHKEM(X25519).DeriveKeyPair from input keying material.
  KeyPairResult hpkeDeriveKeyPair(Uint8List ikm) {
    final p = _toNative(ikm);
    try {
      return _extractKeyPair(
        _bind(
          'cipherbird_hpke_derive_keypair',
          (l, s) =>
              l.lookupFunction<
                CipherBirdKeyPair Function(Pointer<Uint8>, Size),
                CipherBirdKeyPair Function(Pointer<Uint8>, int)
              >(s),
        )(p, ikm.length),
      );
    } finally {
      if (p != nullptr) calloc.free(p);
    }
  }
}
