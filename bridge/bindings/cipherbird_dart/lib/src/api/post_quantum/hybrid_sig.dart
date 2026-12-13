part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdHybridSig on CipherBird {
  bool hybridSigVerify(Uint8List msg, Uint8List sig, Uint8List publicKey) {
    final mp = _toNative(msg), sgp = _toNative(sig), pp = _toNative(publicKey);
    try {
      return _bind(
            'cipherbird_hybrid_sig_verify',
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
          )(mp, msg.length, sgp, sig.length, pp, publicKey.length) ==
          1;
    } finally {
      if (mp != nullptr) {
        calloc.free(mp);
      }
      if (sgp != nullptr) {
        calloc.free(sgp);
      }
      if (pp != nullptr) {
        calloc.free(pp);
      }
    }
  }

  KeyPairResult hybridSigKeygen() => _extractKeyPair(
    _bind(
      'cipherbird_hybrid_sig_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(),
            CipherBirdKeyPair Function()
          >(s),
    )(),
  );

  Uint8List hybridSigSign(Uint8List msg, Uint8List secretKey) {
    final mp = _toNative(msg), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_hybrid_sig_sign',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(mp, msg.length, sp, secretKey.length),
      );
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sp != nullptr) calloc.free(sp);
    }
  }
}
