part of '../../cipher_bird.dart';

/// OPAQUE server login message 2 + opaque server state.
final class OpaqueKe2 {
  /// The KE2 message to send to the client.
  final Uint8List ke2;

  /// The server's state for the finish step; keep it secret and local.
  final Uint8List serverState;

  /// Holds the message and the state.
  OpaqueKe2(this.ke2, this.serverState);
}
