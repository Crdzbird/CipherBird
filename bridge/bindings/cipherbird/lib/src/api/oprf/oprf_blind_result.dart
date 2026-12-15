part of '../../cipher_bird.dart';

/// Client OPRF Blind output: the secret blind + the blinded element to send.
final class OprfBlindResult {
  /// The secret blinding scalar; keep it for the finalize step.
  final Uint8List blind;

  /// The blinded element to send to the server.
  final Uint8List blindedElement;

  /// Holds the blind and the blinded element.
  OprfBlindResult(this.blind, this.blindedElement);
}
