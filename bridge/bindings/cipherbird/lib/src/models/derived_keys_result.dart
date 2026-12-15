part of '../cipher_bird.dart';

/// The six domain-separated keys derived from one entropy source.
final class DerivedKeysResult {
  /// A 32-byte key for the AEAD ciphers.
  final Uint8List symmetricKey;

  /// A 32-byte master key for a vault.
  final Uint8List vaultMasterKey;

  /// A 32-byte seed for an Ed25519 signing key.
  final Uint8List signingSeed;

  /// A 32-byte seed for an X25519 box key.
  final Uint8List boxSeed;

  /// A 32-byte key for SecretStream.
  final Uint8List streamKey;

  /// The 64 bytes of mixed entropy the keys were derived from.
  final Uint8List rawEntropy;

  /// Holds the six keys.
  DerivedKeysResult({
    required this.symmetricKey,
    required this.vaultMasterKey,
    required this.signingSeed,
    required this.boxSeed,
    required this.streamKey,
    required this.rawEntropy,
  });
}
