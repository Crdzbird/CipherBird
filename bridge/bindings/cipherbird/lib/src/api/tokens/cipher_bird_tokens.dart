part of '../../cipher_bird.dart';

typedef _TokenFormatsNative =
    Int32 Function(Pointer<Utf8>, Size, Pointer<Size>);
typedef _TokenFormats = int Function(Pointer<Utf8>, int, Pointer<Size>);
typedef _TokenKeygenNative =
    Int32 Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      Size,
      Pointer<Size>,
      Pointer<Uint8>,
      Size,
      Pointer<Size>,
    );
typedef _TokenKeygen =
    int Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      int,
      Pointer<Size>,
      Pointer<Uint8>,
      int,
      Pointer<Size>,
    );

/// The generic token API (`docs/TOKEN_API.md`): every format by name. A
/// format is its token header without the trailing dot (`v4.local`,
/// `cb1.local`, `cb1.public`); a `.local` format encrypts under a shared key,
/// a `.public` format signs with the secret half of a pair and verifies with
/// the public half. The caller always names the format it expects, and a
/// token whose header differs is [TokenStatus.invalid] before the key is
/// touched. The format-named methods ([pasetoV4LocalEncrypt],
/// [cb1LocalEncrypt] and their peers) are these calls with the format fixed.
extension CipherBirdTokens on CipherBird {
  /// Every format the engine knows, available in this build or not.
  List<TokenFormat> tokenFormats() {
    final f = _bind(
      'cipherbird_token_formats',
      (l, s) => l.lookupFunction<_TokenFormatsNative, _TokenFormats>(s),
    );
    final need = calloc<Size>();
    final int n;
    try {
      final rc = f(nullptr, 0, need);
      n = need.value;
      if (rc != CipherBirdStatus.buffer || n == 0) {
        _tokenCheck(rc, 'token table');
        throw const TokenException(TokenStatus.internal, 'token table');
      }
    } finally {
      calloc.free(need);
    }
    final text = _tokenCall(
      n,
      'token table',
      const [],
      (out, outLen, _) => f(out.cast<Utf8>(), n, outLen),
    );
    final list = jsonDecode(utf8.decode(text)) as List;
    return [
      for (final e in list) TokenFormat.fromJson(e as Map<String, Object?>),
    ];
  }

  /// A fresh key for [format]: the shared key of a local format from the
  /// engine's CSPRNG, or both halves of a public format's pair.
  TokenKeys tokenKeygen(String format) {
    final f = _bind(
      'cipherbird_token_keygen',
      (l, s) => l.lookupFunction<_TokenKeygenNative, _TokenKeygen>(s),
    );
    const publicCap = 1984;
    final name = format.toNativeUtf8();
    final public = calloc<Uint8>(publicCap);
    final publicLen = calloc<Size>();
    try {
      final sk = _tokenCall(
        4096,
        format,
        const [],
        (secret, secretLen, _) =>
            f(name, secret, 4096, secretLen, public, publicCap, publicLen),
      );
      final pk = publicLen.value == 0
          ? null
          : Uint8List.fromList(public.asTypedList(publicLen.value));
      return TokenKeys(sk, pk);
    } finally {
      calloc.free(public);
      calloc.free(publicLen);
      calloc.free(name);
    }
  }
}
