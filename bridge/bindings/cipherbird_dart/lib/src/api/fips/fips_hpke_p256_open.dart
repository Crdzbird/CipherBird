part of '../../cipher_bird.dart';

/// FIPS profile HPKE (DHKEM(P-256), HKDF-SHA256, AES-256-GCM) opening on CipherBird.
extension CipherBirdFipsHpkeP256Open on CipherBird {
  /// Open a one-shot HPKE message with the recipient private and public keys.
  Uint8List fipsHpkeP256Open(
    Uint8List enc,
    Uint8List recipientSecret,
    Uint8List recipientPublic,
    Uint8List ciphertext, {
    Uint8List? info,
    Uint8List? aad,
  }) => _withNativeAll(
    [
      enc,
      recipientSecret,
      recipientPublic,
      info ?? Uint8List(0),
      aad ?? Uint8List(0),
      ciphertext,
    ],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_fips_hpke_p256_open',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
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
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            p[0],
            enc.length,
            p[1],
            recipientSecret.length,
            p[2],
            recipientPublic.length,
            p[3],
            info?.length ?? 0,
            p[4],
            aad?.length ?? 0,
            p[5],
            ciphertext.length,
            out,
          ),
    ),
  );
}
