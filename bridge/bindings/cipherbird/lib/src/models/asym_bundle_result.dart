part of '../cipher_bird.dart';

/// An X25519 key pair for encryption and an Ed25519 key pair for signing.
final class AsymBundleResult {
  /// The X25519 public key, 32 bytes.
  final Uint8List boxPublic;

  /// The X25519 secret key, 32 bytes.
  final Uint8List boxSecret;

  /// The Ed25519 public key, 32 bytes.
  final Uint8List signPublic;

  /// The Ed25519 secret key, 64 bytes.
  final Uint8List signSecret;

  /// Holds the two key pairs.
  AsymBundleResult({
    required this.boxPublic,
    required this.boxSecret,
    required this.signPublic,
    required this.signSecret,
  });
}
