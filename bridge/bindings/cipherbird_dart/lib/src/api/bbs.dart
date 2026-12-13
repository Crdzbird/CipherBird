part of '../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbs on CipherBird {
  /// KeyGen from key material (>= 32 B) + optional key info. Throws on failure.
  KeyPairResult bbsKeygen(Uint8List keyMaterial, {Uint8List? keyInfo}) {
    final km = _toNative(keyMaterial);
    final ki = keyInfo != null ? _toNative(keyInfo) : nullptr;
    try {
      final r = _extractKeyPair(
        _bind(
          'cipherbird_bbs_keygen',
          (l, s) =>
              l.lookupFunction<
                CipherBirdKeyPair Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                ),
                CipherBirdKeyPair Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(km, keyMaterial.length, ki, keyInfo?.length ?? 0),
      );
      if (r.publicKey.isEmpty) {
        throw Exception(
          'cipherbird: bbs keygen failed (key material must be >= 32 bytes)',
        );
      }
      return r;
    } finally {
      if (km != nullptr) calloc.free(km);
      if (ki != nullptr) calloc.free(ki);
    }
  }

  /// Derive the 96-byte public key from a 32-byte secret key.
  Uint8List bbsSkToPk(Uint8List secretKey) {
    final p = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_bbs_sk_to_pk',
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
}
