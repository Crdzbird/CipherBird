part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdHybridKem on CipherBird {
  /// Returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) hybridKemEncapsulate(Uint8List publicKey) {
    final pp = _toNative(publicKey);
    final errPtr = calloc<Pointer<Utf8>>();
    try {
      final r = _lib
          .lookupFunction<
            CipherBirdKemEncapsResult Function(
              Pointer<Uint8>,
              Size,
              Pointer<Pointer<Utf8>>,
            ),
            CipherBirdKemEncapsResult Function(
              Pointer<Uint8>,
              int,
              Pointer<Pointer<Utf8>>,
            )
          >('cipherbird_hybrid_kem_encapsulate')(pp, publicKey.length, errPtr);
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

  Uint8List hybridKemDecapsulate(Uint8List ciphertext, Uint8List secretKey) {
    final cp = _toNative(ciphertext), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_hybrid_kem_decapsulate',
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
        )(cp, ciphertext.length, sp, secretKey.length),
      );
    } finally {
      if (cp != nullptr) calloc.free(cp);
      if (sp != nullptr) calloc.free(sp);
    }
  }
}
