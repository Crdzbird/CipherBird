part of '../../cipher_bird.dart';

/// OPAQUE client login message 1 + opaque client state.
final class OpaqueKe1 {
  /// The KE1 message to send to the server.
  final Uint8List ke1;

  /// The client's state for the next step; keep it secret and local.
  final Uint8List clientState;

  /// Holds the message and the state.
  OpaqueKe1(this.ke1, this.clientState);
}
