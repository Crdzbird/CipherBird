part of '../../cipher_bird.dart';

/// Symmetric operations.
extension CipherBirdSymmetricCommittingEncrypt on CipherBird {
  /// Committing AEAD encrypt. Unlike a plain AEAD, the ciphertext binds the
  /// exact key, so it cannot be opened under a second key (no invisible
  /// salamander / partitioning-oracle attack). [key] is 32 bytes.
  Uint8List committingEncrypt(
    Uint8List plaintext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(
    _symAeadFn('cipherbird_committing_encrypt'),
    plaintext,
    key,
    aad,
  );
}
