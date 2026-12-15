part of '../../cipher_bird.dart';

/// A token call that did not succeed, with the engine's verdict.
final class TokenException implements Exception {
  /// Builds the exception for [status] on [format] (such as `cb1.local`),
  /// with the engine failure [cause] behind it.
  const TokenException(this.status, this.format, [this.cause]);

  /// Why the call failed.
  final TokenStatus status;

  /// The token format the call was about.
  final String format;

  /// The engine failure, with its `CipherBirdStatus` code and message, when
  /// the engine refused the call; null for a check the binding made itself.
  final CipherBirdException? cause;

  @override
  String toString() => switch (status) {
    TokenStatus.invalid => 'cipherbird: invalid $format token',
    TokenStatus.argument => 'cipherbird: $format argument out of range',
    TokenStatus.unavailable =>
      'cipherbird: $format is not available in this build profile',
    TokenStatus.format => 'cipherbird: unknown token format $format',
    _ => 'cipherbird: $format backend failure',
  };
}
