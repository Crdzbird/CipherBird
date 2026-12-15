part of '../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpke on CipherBird {
  /// Fresh X25519 key pair for HPKE.
  KeyPairResult hpkeKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_hpke_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// Deterministic DHKEM(X25519).DeriveKeyPair from input keying material.
  KeyPairResult hpkeDeriveKeyPair(Uint8List ikm) => _withNativeBytes(
    ikm,
    (p, n) => _keyPair(
      (out) => _bind(
        'cipherbird_hpke_derive_keypair',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdKeyPair>),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdKeyPair>)
            >(s),
      )(p, n, out),
    ),
  );
}
