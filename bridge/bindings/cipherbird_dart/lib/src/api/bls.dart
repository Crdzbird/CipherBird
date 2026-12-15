part of '../cipher_bird.dart';

/// BLS12-381 signatures in the basic scheme: keys, signing, verification.
extension CipherBirdBls on CipherBird {
  /// A fresh BLS key pair: a 48-byte public key and a 32-byte secret key.
  KeyPairResult blsKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_bls_keygen',
      (l, s) => l.lookupFunction<_BlsKeygenNative, _BlsKeygenCall>(s),
    )(out),
  );

  /// Signs [msg] with [secretKey]; returns the 96-byte signature.
  Uint8List blsSign(Uint8List msg, Uint8List secretKey) => _withNativeAll(
    [msg, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_bls_sign',
        (l, s) => l.lookupFunction<_BlsSignNative, _BlsSignCall>(s),
      )(p[0], msg.length, p[1], secretKey.length, out),
    ),
  );

  /// Whether [sig] is a valid signature of [msg] under [publicKey]; false for
  /// a bad signature or a key or signature of the wrong size.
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
  /// bytes (per IRTF draft-irtf-cfrg-bls-signature KeyGen); the same IKM
  /// always gives the same key.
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
