part of '../cipher_bird.dart';

/// X25519 + sntrup761 hybrid KEM (a second lattice family).
extension type PqSntrupApi._(CipherBird _l) {
  /// A fresh hybrid key pair.
  KeyPairResult keygen() => _l.sntrupX25519Keygen();

  /// Encapsulates to [publicKey]; returns (ciphertext, sharedSecret).
  (Uint8List, Uint8List) encapsulate(Uint8List publicKey) =>
      _l.sntrupX25519Encapsulate(publicKey);

  /// The 32-byte shared secret from [ciphertext] and [secretKey].
  Uint8List decapsulate(Uint8List ciphertext, Uint8List secretKey) =>
      _l.sntrupX25519Decapsulate(ciphertext, secretKey);
}
