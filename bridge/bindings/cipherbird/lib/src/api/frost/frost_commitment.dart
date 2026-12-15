part of '../../cipher_bird.dart';

/// A participant's public round-1 commitment.
final class FrostCommitment {
  /// The participant's FROST identifier, 1 to n.
  final int identifier;

  /// The commitment to the hiding nonce.
  final Uint8List hiding;

  /// The commitment to the binding nonce.
  final Uint8List binding;

  /// Rebuilds a commitment received from participant [identifier].
  FrostCommitment(this.identifier, this.hiding, this.binding);
}
