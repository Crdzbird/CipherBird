part of '../../cipher_bird.dart';

/// FIPS profile P-256 keys and ECDH on CipherBird: 65-byte public keys, 32-byte private scalars.
extension CipherBirdFipsP256 on CipherBird {
  /// Key pair from the module.
  KeyPairResult fipsP256Keygen() => _keyPair(
    (out) => _bind(
      'cipherbird_fips_p256_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// ECDH shared secret (32 bytes).
  Uint8List fipsP256Ecdh(Uint8List privateKey, Uint8List peerPublic) =>
      _withNativeAll(
        [privateKey, peerPublic],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_fips_p256_ecdh',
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
          )(p[0], privateKey.length, p[1], peerPublic.length, out),
        ),
      );

  /// The public point of a private scalar, computed by libcrypto outside the module boundary.
  Uint8List fipsP256PublicKey(Uint8List privateKey) => _withNativeBytes(
    privateKey,
    (p, n) => _buf(
      (out) => _bind(
        'cipherbird_fips_p256_public_key',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(p, n, out),
    ),
  );
}
