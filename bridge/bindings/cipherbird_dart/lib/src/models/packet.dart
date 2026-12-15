part of '../cipher_bird.dart';

/// The output of a vault seal: everything the vault needs to open it.
final class Packet {
  /// The nonce, the encrypted payload and its tag.
  final Uint8List ciphertext;

  /// The vault's Ed25519 signature, 64 bytes.
  final Uint8List signature;

  /// The Argon2id salt of this packet, 16 bytes.
  final Uint8List kdfSalt;

  /// Holds the three parts of a sealed packet.
  Packet({
    required this.ciphertext,
    required this.signature,
    required this.kdfSalt,
  });
}
