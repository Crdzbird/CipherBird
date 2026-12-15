part of '../../cipher_bird.dart';

/// FIPS profile digests on CipherBird (OpenSSL FIPS Provider, fips=yes).
extension CipherBirdFipsDigest on CipherBird {
  /// Digest [data] with [hash].
  Uint8List fipsDigest(FipsHash hash, Uint8List data) => _withNativeBytes(
    data,
    (p, n) => _buf(
      (out) => _bind(
        'cipherbird_fips_digest',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Int32,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(int, Pointer<Uint8>, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(hash.value, p, n, out),
    ),
  );

  /// HMAC of [data] under [key] (at least 14 bytes).
  Uint8List fipsHmac(FipsHash hash, Uint8List key, Uint8List data) =>
      _withNativeAll(
        [key, data],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_fips_hmac',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Int32,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(hash.value, p[0], key.length, p[1], data.length, out),
        ),
      );
}
