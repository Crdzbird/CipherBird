part of '../cipher_bird.dart';

/// X25519 + ML-KEM-768 hybrid KEM.
extension type PqHybridKemApi._(CipherBird _l) {
  /// A fresh hybrid key pair.
  KeyPairResult keygen() => _l.hybridKemKeygen();

  /// Encapsulates to [publicKey]; returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) encapsulate(Uint8List publicKey) =>
      _l.hybridKemEncapsulate(publicKey);

  /// The 32-byte shared secret from [ciphertext] and [secretKey].
  Uint8List decapsulate(Uint8List ciphertext, Uint8List secretKey) =>
      _l.hybridKemDecapsulate(ciphertext, secretKey);
}
