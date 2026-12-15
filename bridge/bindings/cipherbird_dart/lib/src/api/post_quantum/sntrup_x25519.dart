part of '../../cipher_bird.dart';

/// The sntrup761 plus X25519 hybrid KEM.
extension CipherBirdSntrupX25519 on CipherBird {
  /// The 32-byte shared secret from [ciphertext] and [secretKey].
  Uint8List sntrupX25519Decapsulate(
    Uint8List ciphertext,
    Uint8List secretKey,
  ) => _withNativeAll(
    [ciphertext, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_sntrup_x25519_decapsulate',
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

  /// A fresh sntrup761 plus X25519 key pair.
  KeyPairResult sntrupX25519Keygen() => _keyPair(
    (out) => _bind(
      'cipherbird_sntrup_x25519_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// Encapsulates to [publicKey]; returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) sntrupX25519Encapsulate(Uint8List publicKey) =>
      _withNativeBytes(
        publicKey,
        (pp, n) => _out(
          calloc<CipherBirdKemEncapsResult>(),
          (out) => _bind(
            'cipherbird_sntrup_x25519_encapsulate',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdKemEncapsResult>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdKemEncapsResult>,
                  )
                >(s),
          )(pp, n, out),
          (o) => (_copyBuf(o.ref.ciphertext), _copyBuf(o.ref.sharedSecret)),
        ),
      );
}
