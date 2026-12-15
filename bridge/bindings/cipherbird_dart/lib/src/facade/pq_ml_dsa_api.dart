part of '../cipher_bird.dart';

/// ML-DSA (FIPS 204) signatures.
extension type PqMlDsaApi._(CipherBird _l) {
  /// A fresh key pair at [level].
  KeyPairResult keygen(MlDsaLevel level) => _l.mlDsaKeygen(level);

  /// Signs [msg] with the [level] [secretKey].
  Uint8List sign(Uint8List msg, Uint8List secretKey, MlDsaLevel level) =>
      _l.mlDsaSign(msg, secretKey, level);

  /// Whether [sig] over [msg] holds under [publicKey]; false for a bad signature or wrong-size input.
  bool verify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    MlDsaLevel level,
  ) => _l.mlDsaVerify(msg, sig, publicKey, level);
}
