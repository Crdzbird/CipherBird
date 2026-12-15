part of '../cipher_bird.dart';

/// ML-KEM (FIPS 203) and the X25519 plus ML-KEM-768 hybrid key pair.
extension CipherBirdPostQuantum on CipherBird {
  /// A fresh ML-KEM key pair at [level].
  KeyPairResult mlKemKeygen(MlKemLevel level) => _keyPair(
    (out) => _bind(
      'cipherbird_ml_kem_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Int32, Pointer<CipherBirdKeyPair>),
            int Function(int, Pointer<CipherBirdKeyPair>)
          >(s),
    )(level.value, out),
  );

  /// Encapsulates to [publicKey]; returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) mlKemEncapsulate(
    Uint8List publicKey,
    MlKemLevel level,
  ) => _withNativeBytes(
    publicKey,
    (pp, n) => _out(
      calloc<CipherBirdKemEncapsResult>(),
      (out) => _bind(
        'cipherbird_ml_kem_encapsulate',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Int32,
                Pointer<CipherBirdKemEncapsResult>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                int,
                Pointer<CipherBirdKemEncapsResult>,
              )
            >(s),
      )(pp, n, level.value, out),
      (o) => (_copyBuf(o.ref.ciphertext), _copyBuf(o.ref.sharedSecret)),
    ),
  );

  /// The shared secret from [ciphertext] and the [level] [secretKey].
  Uint8List mlKemDecapsulate(
    Uint8List ciphertext,
    Uint8List secretKey,
    MlKemLevel level,
  ) => _withNativeAll(
    [ciphertext, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_ml_kem_decapsulate',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Int32,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], ciphertext.length, p[1], secretKey.length, level.value, out),
    ),
  );

  /// A fresh X25519 plus ML-KEM-768 hybrid key pair.
  KeyPairResult hybridKemKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_hybrid_kem_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );
}
