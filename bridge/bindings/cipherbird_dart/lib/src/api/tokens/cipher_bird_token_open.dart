part of '../../cipher_bird.dart';

typedef _TokenCapNative = Size Function(Size);
typedef _TokenCap = int Function(int);

/// The one call shape every token consumer shares: a capacity helper, then
/// the engine writing the message into a buffer this side provides, which is
/// wiped whatever the verdict.
extension CipherBirdTokenOpen on CipherBird {
  Uint8List _tokenOpen(
    String capSymbol,
    String openSymbol,
    String format,
    String token,
    Uint8List key,
    Uint8List? expectedFooter,
    Uint8List? implicit,
  ) {
    final text = Uint8List.fromList(utf8.encode(token));
    final f = expectedFooter ?? Uint8List(0), i = implicit ?? Uint8List(0);
    final cap = _bind(
      capSymbol,
      (l, s) => l.lookupFunction<_TokenCapNative, _TokenCap>(s),
    )(text.length);
    if (cap == 0) {
      throw TokenException(TokenStatus.invalid, format);
    }
    final open = _bind(
      openSymbol,
      (l, s) => l.lookupFunction<_TokenCallNative, _TokenCall>(s),
    );
    return _tokenCall(
      cap,
      format,
      [text, key, f, i],
      (out, outLen, p) => open(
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
  }
}
