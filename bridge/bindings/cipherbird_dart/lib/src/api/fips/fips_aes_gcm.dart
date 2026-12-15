part of '../../cipher_bird.dart';

typedef _FipsAesGcmNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _FipsAesGcmCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );

/// FIPS profile AES-256-GCM on CipherBird; the IV is built inside the module.
extension CipherBirdFipsAesGcm on CipherBird {
  /// Encrypt: wire = iv(12) | ciphertext | tag(16).
  Uint8List fipsAesGcmEncrypt(
    Uint8List key,
    Uint8List plaintext, {
    Uint8List? aad,
  }) => _fipsAesGcm('cipherbird_fips_aes_gcm_encrypt', key, plaintext, aad);

  /// Decrypt a wire blob; any failure is "authentication failed".
  Uint8List fipsAesGcmDecrypt(
    Uint8List key,
    Uint8List wire, {
    Uint8List? aad,
  }) => _fipsAesGcm('cipherbird_fips_aes_gcm_decrypt', key, wire, aad);

  Uint8List _fipsAesGcm(
    String symbol,
    Uint8List key,
    Uint8List input,
    Uint8List? aad,
  ) => _withNativeAll(
    [key, input, aad ?? Uint8List(0)],
    (p) => _buf(
      (out) => _bind(
        symbol,
        (l, s) => l.lookupFunction<_FipsAesGcmNative, _FipsAesGcmCall>(s),
      )(p[0], key.length, p[1], input.length, p[2], aad?.length ?? 0, out),
    ),
  );
}
