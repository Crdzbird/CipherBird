part of '../../cipher_bird.dart';

/// Symmetric operations.
extension CipherBirdSymmetricCommittingDecrypt on CipherBird {
  /// Committing AEAD decrypt. Throws if the key/AAD don't match or the
  /// commitment check fails. [key] is 32 bytes.
  Uint8List committingDecrypt(
    Uint8List ciphertext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(
    _symAeadFn('cipherbird_committing_decrypt'),
    ciphertext,
    key,
    aad,
  );
}
