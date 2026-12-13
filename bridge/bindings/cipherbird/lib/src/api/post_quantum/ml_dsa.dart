part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdMlDsa on CipherBird {
  bool mlDsaVerify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    MlDsaLevel level,
  ) {
    final mp = _toNative(msg), sgp = _toNative(sig), pp = _toNative(publicKey);
    try {
      return _bind(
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
            mp,
            msg.length,
            sgp,
            sig.length,
            pp,
            publicKey.length,
            level.value,
          ) ==
          1;
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sgp != nullptr) calloc.free(sgp);
      if (pp != nullptr) calloc.free(pp);
    }
  }

  KeyPairResult mlDsaKeygen(MlDsaLevel level) => _extractKeyPair(
    _bind(
      'cipherbird_ml_dsa_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(Int32),
            CipherBirdKeyPair Function(int)
          >(s),
    )(level.value),
  );

  Uint8List mlDsaSign(Uint8List msg, Uint8List secretKey, MlDsaLevel level) {
    final mp = _toNative(msg), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ml_dsa_sign',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                  Int32,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                  int,
                )
              >(s),
        )(mp, msg.length, sp, secretKey.length, level.value),
      );
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sp != nullptr) calloc.free(sp);
    }
  }
}
