part of '../cipher_bird.dart';

/// Ed25519 + ML-DSA-65 hybrid signatures.
extension type PqHybridSigApi._(CipherBird _l) {
  /// A fresh hybrid signing key pair.
  KeyPairResult keygen() => _l.hybridSigKeygen();

  /// Signs [msg] with [secretKey].
  Uint8List sign(Uint8List msg, Uint8List secretKey) =>
      _l.hybridSigSign(msg, secretKey);

  /// Whether [sig] over [msg] holds under [publicKey]; false for a bad signature or wrong-size input.
  bool verify(Uint8List msg, Uint8List sig, Uint8List publicKey) =>
      _l.hybridSigVerify(msg, sig, publicKey);
}
