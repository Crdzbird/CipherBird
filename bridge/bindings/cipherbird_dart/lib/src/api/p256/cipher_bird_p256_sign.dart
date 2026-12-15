part of '../../cipher_bird.dart';

/// Signing and verifying with P-256; see [CipherBirdP256].
extension CipherBirdP256Sign on CipherBird {
  /// ECDSA over SHA-256([message]) under a 32-byte [secretKey]: the raw
  /// 64-byte `r || s` a JWS ES256 signature carries. The message is hashed
  /// inside the call. `s` is not normalised, so a signature is malleable and
  /// must not serve as an identifier.
  Uint8List p256Sign(Uint8List secretKey, Uint8List message) => _withNativeAll(
    [secretKey, message],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_p256_sign',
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
      )(p[0], secretKey.length, p[1], message.length, out),
    ),
  );

  /// Whether [signature], 64 bytes of `r || s` with each half in 1..n-1,
  /// verifies over SHA-256([message]) under a 65-byte uncompressed
  /// [publicKey] on the curve. Any other length, range or encoding is false.
  /// Both halves of the `s` range are accepted, as JWS requires.
  bool p256Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
  ) => _withNativeAll(
    [publicKey, message, signature],
    (p) => _verified(
      _bind(
        'cipherbird_p256_verify',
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
