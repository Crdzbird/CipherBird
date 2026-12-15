part of '../../cipher_bird.dart';

/// FIPS profile ECDSA on CipherBird (SHA-256, DER signatures).
extension CipherBirdFipsP256Sign on CipherBird {
  /// Sign [message].
  Uint8List fipsP256Sign(Uint8List privateKey, Uint8List message) =>
      _withNativeAll(
        [privateKey, message],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_fips_p256_sign',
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
          )(p[0], privateKey.length, p[1], message.length, out),
        ),
      );

  /// Verify a signature: true when it holds, false when it does not or an
  /// argument is malformed; throws a [CipherBirdException] when the fips
  /// layer is unavailable or fails.
  bool fipsP256Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
  ) => _withNativeAll(
    [publicKey, message, signature],
    (p) => _verified(
      _bind(
        'cipherbird_fips_p256_verify',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
              )
            >(s),
      )(p[0], publicKey.length, p[1], message.length, p[2], signature.length),
    ),
  );
}
