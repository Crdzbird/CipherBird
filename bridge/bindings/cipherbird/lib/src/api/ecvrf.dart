part of '../cipher_bird.dart';

/// ECVRF (RFC 9381) methods on CipherBird.
extension CipherBirdEcvrf on CipherBird {
  /// ECVRF key pair (pk 32 B, sk = 32-byte seed).
  KeyPairResult ecvrfKeygen() => _extractKeyPair(
    _bind(
      'cipherbird_ecvrf_keygen',
      (l, s) =>
          l.lookupFunction<
            CipherBirdKeyPair Function(),
            CipherBirdKeyPair Function()
          >(s),
    )(),
  );

  /// Derive the public key Y = x,B from a 32-byte secret seed.
  Uint8List ecvrfPublicKey(Uint8List secretKey) {
    final p = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ecvrf_public_key',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(Pointer<Uint8>, Size),
                CipherBirdBufferResult Function(Pointer<Uint8>, int)
              >(s),
        )(p, secretKey.length),
      );
    } finally {
      if (p != nullptr) calloc.free(p);
    }
  }

  /// Prove: returns the 80-byte proof for (sk, alpha).
  Uint8List ecvrfProve(Uint8List secretKey, Uint8List alpha) {
    final ps = _toNative(secretKey), pa = _toNative(alpha);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ecvrf_prove',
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
        )(ps, secretKey.length, pa, alpha.length),
      );
    } finally {
      if (ps != nullptr) calloc.free(ps);
      if (pa != nullptr) calloc.free(pa);
    }
  }

  /// proof_to_hash: returns the 64-byte VRF output beta for a proof.
  Uint8List ecvrfProofToHash(Uint8List proof) {
    final p = _toNative(proof);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ecvrf_proof_to_hash',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(Pointer<Uint8>, Size),
                CipherBirdBufferResult Function(Pointer<Uint8>, int)
              >(s),
        )(p, proof.length),
      );
    } finally {
      if (p != nullptr) calloc.free(p);
    }
  }
}
