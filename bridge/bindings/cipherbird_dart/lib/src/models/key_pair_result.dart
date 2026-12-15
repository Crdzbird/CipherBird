part of '../cipher_bird.dart';

/// A public and secret key of one algorithm.
final class KeyPairResult {
  /// The public key, safe to share.
  final Uint8List publicKey;

  /// The secret key; wipe it when done.
  final Uint8List secretKey;

  /// Holds the two keys.
  KeyPairResult({required this.publicKey, required this.secretKey});
}
