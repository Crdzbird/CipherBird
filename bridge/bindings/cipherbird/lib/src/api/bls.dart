part of '../cipher_bird.dart';

/// Bls operations.
extension CipherBirdBls on CipherBird {
  KeyPairResult blsKeygen() => _extractKeyPair(
    _bind(
      'cipherbird_bls_keygen',
      (l, s) => l.lookupFunction<_BlsKeygenNative, _BlsKeygenCall>(s),
    )(),
  );

  Uint8List blsSign(Uint8List msg, Uint8List secretKey) {
    final mp = _toNative(msg), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_bls_sign',
          (l, s) => l.lookupFunction<_BlsSignNative, _BlsSignCall>(s),
        )(mp, msg.length, sp, secretKey.length),
      );
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sp != nullptr) calloc.free(sp);
    }
  }

  bool blsVerify(Uint8List msg, Uint8List sig, Uint8List publicKey) {
    final mp = _toNative(msg), sgp = _toNative(sig), pp = _toNative(publicKey);
    try {
      return _bind(
            'cipherbird_bls_verify',
            (l, s) => l.lookupFunction<_BlsVerifyNative, _BlsVerifyCall>(s),
          )(mp, msg.length, sgp, sig.length, pp, publicKey.length) ==
          1;
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sgp != nullptr) calloc.free(sgp);
      if (pp != nullptr) calloc.free(pp);
    }
  }

  /// Deterministic BLS keygen from input key material. [ikm] must be >= 32
  /// bytes (per IRTF draft-irtf-cfrg-bls-signature KeyGen). Same IKM -> same key.
  KeyPairResult blsKeygenFromIkm(Uint8List ikm) {
    if (ikm.length < 32) {
      throw ArgumentError(
        'BLS keygen IKM must be >= 32 bytes, got ${ikm.length}',
      );
    }
    final ip = _toNative(ikm);
    try {
      return _requireKeyPair(
        _extractKeyPair(
          _bind(
            'cipherbird_bls_keygen_from_ikm',
            (l, s) => l
                .lookupFunction<_BlsKeygenFromIkmNative, _BlsKeygenFromIkmCall>(
                  s,
                ),
          )(ip, ikm.length),
        ),
        'BLS',
      );
    } finally {
      if (ip != nullptr) calloc.free(ip);
    }
  }
}
