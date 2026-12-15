part of '../../cipher_bird.dart';

typedef _TokenAcceptCapNative =
    Int32 Function(Pointer<Utf8>, Size, Pointer<Size>);
typedef _TokenAcceptCap = int Function(Pointer<Utf8>, int, Pointer<Size>);

/// Accepting a token of any format (`docs/TOKEN_API.md`).
extension CipherBirdTokenAccept on CipherBird {
  /// Accepts [token] as [format]: decrypts it under [key] for a local format,
  /// or verifies it with [key], the public half of a pair, for a public
  /// format, and returns the payload. The token's header must be [format];
  /// any other header is [TokenStatus.invalid], decided before the key is
  /// used, so the header inside a token never chooses the algorithm.
  /// [expectedFooter] and [implicit] must match exactly, and every failure
  /// that depends on the token is the one [TokenStatus.invalid] verdict. The
  /// buffer the engine wrote into is wiped whatever the verdict.
  Uint8List tokenAccept(
    String format,
    String token,
    Uint8List key, {
    Uint8List? expectedFooter,
    Uint8List? implicit,
  }) {
    final text = Uint8List.fromList(utf8.encode(token));
    final f = expectedFooter ?? Uint8List(0), i = implicit ?? Uint8List(0);
    final name = format.toNativeUtf8();
    try {
      final cap = _tokenSize(
        format,
        (o) => _bind(
          'cipherbird_token_accept_cap',
          (l, s) => l.lookupFunction<_TokenAcceptCapNative, _TokenAcceptCap>(s),
        )(name, text.length, o),
      );
      final accept = _bind(
        'cipherbird_token_accept',
        (l, s) => l.lookupFunction<_TokenNamedCallNative, _TokenNamedCall>(s),
      );
      final payload = _tokenCall(
        cap,
        format,
        [text, key, f, i],
        (out, outLen, p) => accept(
          name,
          out,
          cap,
          outLen,
          p[0],
          text.length,
          p[1],
          key.length,
          p[2],
          f.length,
          p[3],
          i.length,
        ),
      );
      if (cap == 0) {
        throw TokenException(TokenStatus.invalid, format);
      }
      return payload;
    } finally {
      calloc.free(name);
    }
  }
}
