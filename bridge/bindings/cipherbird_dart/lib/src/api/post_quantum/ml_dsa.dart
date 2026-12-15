part of '../../cipher_bird.dart';

/// ML-DSA (FIPS 204) signatures at three security levels.
extension CipherBirdMlDsa on CipherBird {
  /// Whether [sig] over [msg] holds under the [level] [publicKey]; false for a bad signature
  /// or a key or signature of the wrong size.
  bool mlDsaVerify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    MlDsaLevel level,
  ) => _withNativeAll(
    [msg, sig, publicKey],
    (p) => _verified(
      _bind(
        'cipherbird_ml_dsa_verify',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Int32,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                int,
              )
            >(s),
      )(
        p[0],
        msg.length,
        p[1],
        sig.length,
        p[2],
        publicKey.length,
        level.value,
      ),
    ),
  );

  /// A fresh ML-DSA key pair at [level].
  KeyPairResult mlDsaKeygen(MlDsaLevel level) => _keyPair(
    (out) => _bind(
      'cipherbird_ml_dsa_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Int32, Pointer<CipherBirdKeyPair>),
            int Function(int, Pointer<CipherBirdKeyPair>)
          >(s),
    )(level.value, out),
  );

  /// Signs [msg] with the [level] [secretKey].
  Uint8List mlDsaSign(Uint8List msg, Uint8List secretKey, MlDsaLevel level) =>
      _withNativeAll(
        [msg, secretKey],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_ml_dsa_sign',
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
          )(p[0], msg.length, p[1], secretKey.length, level.value, out),
        ),
      );
}
