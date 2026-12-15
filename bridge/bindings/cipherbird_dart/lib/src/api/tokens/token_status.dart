part of '../../cipher_bird.dart';

/// Outcome of a token call.
///
/// Since engine ABI v4 the token functions return the common
/// `CipherBirdStatus` codes; [TokenException.cause] carries that status and
/// the engine message, and [fromStatus] maps it onto these values.
enum TokenStatus {
  /// The token was produced or opened.
  ok(0),

  /// The token failed in a way that depends on its content: format, header,
  /// encoding, footer, tag or signature. One verdict for all of them, so a
  /// caller cannot be used as an oracle.
  invalid(-1),

  /// A caller error that does not depend on the token: a key of the wrong
  /// length, an input over the maximum, a buffer too small.
  argument(-2),

  /// The engine failed.
  internal(-3),

  /// The format exists but is not in the linked profile: cb1 in the bank
  /// profile, every format in the fips profile.
  unavailable(-4),

  /// The format name matches no format this engine knows;
  /// [CipherBirdTokens.tokenFormats] lists them.
  format(-5);

  const TokenStatus(this.code);

  /// The return code of engine ABI v3, kept for compatibility. ABI v4
  /// reports a `CipherBirdStatus` code instead; see [fromStatus].
  final int code;

  /// The status for an ABI v3 return code; unknown codes read as [internal].
  static TokenStatus fromCode(int code) => TokenStatus.values.firstWhere(
    (s) => s.code == code,
    orElse: () => TokenStatus.internal,
  );

  /// The status for an engine ABI v4 `CipherBirdStatus` code. The engine
  /// reports an unknown format name as an argument error, told apart by its
  /// [message]; a length over the format's maximum or a buffer too small is
  /// [argument]; any code not named here reads as [internal].
  static TokenStatus fromStatus(int status, [String message = '']) =>
      switch (status) {
        CipherBirdStatus.ok => ok,
        CipherBirdStatus.verify || CipherBirdStatus.format => invalid,
        CipherBirdStatus.argument when message.contains('unknown format') =>
          format,
        CipherBirdStatus.argument ||
        CipherBirdStatus.limit ||
        CipherBirdStatus.buffer => argument,
        CipherBirdStatus.unavailable => unavailable,
        _ => internal,
      };
}
