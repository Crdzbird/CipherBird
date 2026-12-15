part of '../cipher_bird.dart';

/// SLH-DSA (FIPS 205) hash-based signatures.
extension type PqSlhDsaApi._(CipherBird _l) {
  /// A fresh key pair for [level] and [hash].
  KeyPairResult keygen(SlhDsaLevel level, SlhDsaHash hash) =>
      _l.slhDsaKeygen(level, hash);

  /// Signs [msg] with a [secretKey] of the same [level] and [hash].
  Uint8List sign(
    Uint8List msg,
    Uint8List secretKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) => _l.slhDsaSign(msg, secretKey, level, hash);

  /// Whether [sig] over [msg] holds under [publicKey]; false for a bad signature or wrong-size input.
  bool verify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) => _l.slhDsaVerify(msg, sig, publicKey, level, hash);
}
