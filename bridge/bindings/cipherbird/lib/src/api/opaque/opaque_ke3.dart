part of '../../cipher_bird.dart';

/// OPAQUE client login message 3 + the session key + export key.
final class OpaqueKe3 {
  /// The KE3 message to send to the server.
  final Uint8List ke3;

  /// The session key both sides now share.
  final Uint8List sessionKey;

  /// The client's export key, stable across logins for this registration.
  final Uint8List exportKey;

  /// Holds the message and the two keys.
  OpaqueKe3(this.ke3, this.sessionKey, this.exportKey);
}
