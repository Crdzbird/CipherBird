part of '../../cipher_bird.dart';

typedef _TokenIssueLenNative =
    Int32 Function(Pointer<Utf8>, Size, Size, Pointer<Size>);
typedef _TokenIssueLen = int Function(Pointer<Utf8>, int, int, Pointer<Size>);
typedef _TokenNamedCallNative =
    Int32 Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      Size,
      Pointer<Size>,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );
typedef _TokenNamedCall =
    int Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      int,
      Pointer<Size>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
    );

/// Issuing a token of any format (`docs/TOKEN_API.md`).
extension CipherBirdTokenIssue on CipherBird {
  /// Issues a token in [format]: encrypts [payload] under [key] for a local
  /// format, or signs it with [key], the secret half of a pair, for a public
  /// format. The [footer] travels in clear and is authenticated; the
  /// [implicit] assertion is authenticated but never stored. Throws
  /// [TokenException] with [TokenStatus.format] for an unknown format,
  /// [TokenStatus.unavailable] for one this build lacks and
  /// [TokenStatus.argument] for a key of the wrong length or an input over
  /// the format's maximum.
  String tokenIssue(
    String format,
    Uint8List key,
    Uint8List payload, {
    Uint8List? footer,
    Uint8List? implicit,
  }) {
    final f = footer ?? Uint8List(0), i = implicit ?? Uint8List(0);
    final name = format.toNativeUtf8();
    try {
      final len = _tokenSize(
        format,
        (o) => _bind(
          'cipherbird_token_issue_len',
          (l, s) => l.lookupFunction<_TokenIssueLenNative, _TokenIssueLen>(s),
        )(name, payload.length, f.length, o),
      );
      final issue = _bind(
        'cipherbird_token_issue',
        (l, s) => l.lookupFunction<_TokenNamedCallNative, _TokenNamedCall>(s),
      );
      return String.fromCharCodes(
        _tokenCall(
          len,
          format,
          [key, payload, f, i],
          (out, outLen, p) => issue(
            name,
            out,
            len,
            outLen,
            p[0],
            key.length,
            p[1],
            payload.length,
            p[2],
            f.length,
            p[3],
            i.length,
          ),
        ),
      );
    } finally {
      calloc.free(name);
    }
  }
}
