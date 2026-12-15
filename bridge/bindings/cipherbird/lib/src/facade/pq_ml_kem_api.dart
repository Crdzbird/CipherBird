part of '../cipher_bird.dart';

/// ML-KEM (FIPS 203) key encapsulation.
extension type PqMlKemApi._(CipherBird _l) {
  /// A fresh key pair at [level].
  KeyPairResult keygen(MlKemLevel level) => _l.mlKemKeygen(level);

  /// Encapsulates to [publicKey]; returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) encapsulate(Uint8List publicKey, MlKemLevel level) =>
      _l.mlKemEncapsulate(publicKey, level);

  /// The shared secret from [ciphertext] and the [level] [secretKey].
  Uint8List decapsulate(
    Uint8List ciphertext,
    Uint8List secretKey,
    MlKemLevel level,
  ) => _l.mlKemDecapsulate(ciphertext, secretKey, level);
}
