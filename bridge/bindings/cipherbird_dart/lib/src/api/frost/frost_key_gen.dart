part of '../../cipher_bird.dart';

/// FROST trusted-dealer output: the group public key plus per-participant
/// shares. Share i (0-based) has FROST identifier i+1. Keep [secretShares]
/// private; distribute one to each participant.
final class FrostKeyGen {
  /// The group's Ed25519 public key that verifies the threshold signature.
  final Uint8List groupPublicKey;

  /// One secret share per participant, in identifier order.
  final List<Uint8List> secretShares;

  /// One public verification share per participant, in identifier order.
  final List<Uint8List> publicShares;

  /// Holds the dealer's output.
  FrostKeyGen(this.groupPublicKey, this.secretShares, this.publicShares);
}
