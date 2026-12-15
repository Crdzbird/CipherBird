part of '../../cipher_bird.dart';

typedef _TokenLenNative = Size Function(Size, Size);
typedef _TokenLen = int Function(int, int);
typedef _TokenCallNative =
    Int32 Function(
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
typedef _TokenCall =
    int Function(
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

/// The one call shape every token producer shares: a length helper, then the
/// engine writing the token text into a buffer this side provides.
extension CipherBirdTokenSeal on CipherBird {
  String _tokenSeal(
    String lenSymbol,
    String sealSymbol,
    String format,
    Uint8List key,
    Uint8List message,
    Uint8List? footer,
    Uint8List? implicit,
  ) {
    final f = footer ?? Uint8List(0), i = implicit ?? Uint8List(0);
    final len = _bind(
      lenSymbol,
      (l, s) => l.lookupFunction<_TokenLenNative, _TokenLen>(s),
    )(message.length, f.length);
    if (len == 0) {
      throw TokenException(TokenStatus.argument, format);
    }
    final seal = _bind(
      sealSymbol,
      (l, s) => l.lookupFunction<_TokenCallNative, _TokenCall>(s),
    );
    return String.fromCharCodes(
      _tokenCall(
        len,
        format,
        [key, message, f, i],
        (out, outLen, p) => seal(
          out,
          len,
          outLen,
          p[0],
          key.length,
          p[1],
          message.length,
          p[2],
          f.length,
          p[3],
          i.length,
        ),
      ),
    );
  }
}
