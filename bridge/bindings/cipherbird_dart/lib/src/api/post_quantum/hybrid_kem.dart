part of '../../cipher_bird.dart';

/// The X25519 plus ML-KEM-768 hybrid KEM: secure while either half holds.
extension CipherBirdHybridKem on CipherBird {
  /// Encapsulates to [publicKey]; returns (ciphertext, 32-byte sharedSecret).
  (Uint8List, Uint8List) hybridKemEncapsulate(Uint8List publicKey) =>
      _withNativeBytes(
        publicKey,
        (pp, n) => _out(
          calloc<CipherBirdKemEncapsResult>(),
          (out) => _bind(
            'cipherbird_hybrid_kem_encapsulate',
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

  /// The 32-byte shared secret from [ciphertext] and [secretKey].
  Uint8List hybridKemDecapsulate(Uint8List ciphertext, Uint8List secretKey) =>
      _withNativeAll(
        [ciphertext, secretKey],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_hybrid_kem_decapsulate',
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
