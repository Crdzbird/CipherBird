part of '../../cipher_bird.dart';

typedef _TokenPeekFormatNative =
    Int32 Function(Pointer<Uint8>, Size, Pointer<Utf8>, Size, Pointer<Size>);
typedef _TokenPeekFormat =
    int Function(Pointer<Uint8>, int, Pointer<Utf8>, int, Pointer<Size>);
typedef _TokenPeekFooterNative =
    Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _TokenPeekFooter =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);

/// Reading a token before verifying it (`docs/TOKEN_API.md`). Nothing these
/// return is trusted until [CipherBirdTokenAccept.tokenAccept] succeeds.
extension CipherBirdTokenPeek on CipherBird {
  /// The header of [token] as a format name (`cb1.local`), UNVERIFIED, or an
  /// empty string when the text has no header of the known shape. The name
  /// need not be a format this engine knows; a verifier checks it against
  /// its own allow-list and then calls [tokenAccept] with the format it chose.
  String tokenPeekFormat(String token) {
    if (token.isEmpty) return '';
    final text = Uint8List.fromList(utf8.encode(token));
    final f = _bind(
      'cipherbird_token_peek_format',
      (l, s) => l.lookupFunction<_TokenPeekFormatNative, _TokenPeekFormat>(s),
    );
    try {
      return String.fromCharCodes(
        _tokenCall(
          text.length,
          'token',
          [text],
          (out, outLen, p) =>
              f(p[0], text.length, out.cast<Utf8>(), text.length, outLen),
        ),
      );
    } on TokenException catch (e) {
      if (e.cause?.status == CipherBirdStatus.format) {
        return '';
      }
      rethrow;
    }
  }

  /// The decoded footer of [token], UNVERIFIED, the usual place for a key id,
  /// so a verifier can pick a key; null when the token has no footer. Throws
  /// [TokenStatus.invalid] when the text has no header of the known shape or
  /// the footer is not base64url. The footer [tokenAccept] compares is the
  /// caller's expected footer, never the one read here.
  Uint8List? tokenPeekFooter(String token) {
    final text = Uint8List.fromList(utf8.encode(token));
    final f = _bind(
      'cipherbird_token_peek_footer',
      (l, s) => l.lookupFunction<_TokenPeekFooterNative, _TokenPeekFooter>(s),
    );
    final footer = _tokenCall(text.length, 'token', [
      text,
    ], (out, outLen, p) => f(p[0], text.length, out, text.length, outLen));
    return footer.isEmpty ? null : footer;
  }
}
