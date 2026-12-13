part of '../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdPostQuantum on CipherBird {
  KeyPairResult mlKemKeygen(MlKemLevel level) => _extractKeyPair(
    _bind(
      'cipherbird_ml_kem_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(Int32),
            CipherBirdKeyPair Function(int)
          >(s),
    )(level.value),
  );

  /// Returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) mlKemEncapsulate(
    Uint8List publicKey,
    MlKemLevel level,
  ) {
    final pp = _toNative(publicKey);
    final errPtr = calloc<Pointer<Utf8>>();
    try {
      final r = _lib
          .lookupFunction<
            CipherBirdKemEncapsResult Function(
              Pointer<Uint8>,
              Size,
              Int32,
              Pointer<Pointer<Utf8>>,
            ),
            CipherBirdKemEncapsResult Function(
              Pointer<Uint8>,
              int,
              int,
              Pointer<Pointer<Utf8>>,
            )
          >(
            'cipherbird_ml_kem_encapsulate',
          )(pp, publicKey.length, level.value, errPtr);
      if (errPtr.value != nullptr) {
        final m = errPtr.value.toDartString();
        _core.strFree(errPtr.value);
        throw Exception(m);
      }
      return (_copyBuf(r.ciphertext), _copyBuf(r.sharedSecret));
    } finally {
      if (pp != nullptr) calloc.free(pp);
      calloc.free(errPtr);
    }
  }

  Uint8List mlKemDecapsulate(
    Uint8List ciphertext,
    Uint8List secretKey,
    MlKemLevel level,
  ) {
    final cp = _toNative(ciphertext), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ml_kem_decapsulate',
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
        )(cp, ciphertext.length, sp, secretKey.length, level.value),
      );
    } finally {
      if (cp != nullptr) calloc.free(cp);
      if (sp != nullptr) calloc.free(sp);
    }
  }

  KeyPairResult hybridKemKeygen() => _extractKeyPair(
    _bind(
      'cipherbird_hybrid_kem_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(),
            CipherBirdKeyPair Function()
          >(s),
    )(),
  );
}
