part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdMlDsa on CipherBird {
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
