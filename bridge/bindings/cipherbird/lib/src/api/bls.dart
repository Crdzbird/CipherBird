part of '../cipher_bird.dart';

/// Bls operations.
extension CipherBirdBls on CipherBird {
  KeyPairResult blsKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_bls_keygen',
      (l, s) => l.lookupFunction<_BlsKeygenNative, _BlsKeygenCall>(s),
    )(out),
  );

  Uint8List blsSign(Uint8List msg, Uint8List secretKey) => _withNativeAll(
    [msg, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_bls_sign',
        (l, s) => l.lookupFunction<_BlsSignNative, _BlsSignCall>(s),
      )(p[0], msg.length, p[1], secretKey.length, out),
    ),
  );

  bool blsVerify(Uint8List msg, Uint8List sig, Uint8List publicKey) =>
      _withNativeAll(
        [msg, sig, publicKey],
        (p) => _verified(
          _bind(
            'cipherbird_bls_verify',
            (l, s) => l.lookupFunction<_BlsVerifyNative, _BlsVerifyCall>(s),
          )(p[0], msg.length, p[1], sig.length, p[2], publicKey.length),
        ),
      );

  /// Deterministic BLS keygen from input key material. [ikm] must be >= 32
  /// bytes (per IRTF draft-irtf-cfrg-bls-signature KeyGen). Same IKM -> same key.
  KeyPairResult blsKeygenFromIkm(Uint8List ikm) {
    if (ikm.length < 32) {
      throw ArgumentError(
        'BLS keygen IKM must be >= 32 bytes, got ${ikm.length}',
      );
    }
    return _withNativeBytes(
      ikm,
      (p, n) => _keyPair(
        (out) => _bind(
          'cipherbird_bls_keygen_from_ikm',
          (l, s) =>
              l.lookupFunction<_BlsKeygenFromIkmNative, _BlsKeygenFromIkmCall>(
                s,
              ),
        )(p, n, out),
      ),
    );
  }
}
