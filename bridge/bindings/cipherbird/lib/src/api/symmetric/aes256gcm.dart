part of '../../cipher_bird.dart';

/// Symmetric operations.
extension CipherBirdAes256Gcm on CipherBird {
  /// AES-256-GCM encrypt.
  Uint8List aes256gcmEncrypt(
    Uint8List plaintext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(_symmetric.aes256gcmEnc, plaintext, key, aad);

  /// AES-256-GCM decrypt.
  Uint8List aes256gcmDecrypt(
    Uint8List ciphertext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(_symmetric.aes256gcmDec, ciphertext, key, aad);

  /// Check if AES-256-GCM is available on this CPU.
  bool aes256gcmAvailable() => _symmetric.aes256gcmAvailable() != 0;
}
