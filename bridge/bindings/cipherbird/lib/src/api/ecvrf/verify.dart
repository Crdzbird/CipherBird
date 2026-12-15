part of '../../cipher_bird.dart';

/// ECVRF (RFC 9381) methods on CipherBird.
extension CipherBirdEcvrfVerify on CipherBird {
  /// Verify: returns the 64-byte beta on success; throws if the proof is
  /// invalid (a [CipherBirdException] with status `CIPHERBIRD_E_VERIFY`).
  Uint8List ecvrfVerify(
    Uint8List publicKey,
    Uint8List alpha,
    Uint8List proof,
  ) => _withNativeAll(
    [publicKey, alpha, proof],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_ecvrf_verify',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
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
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], publicKey.length, p[1], alpha.length, p[2], proof.length, out),
    ),
  );
}
