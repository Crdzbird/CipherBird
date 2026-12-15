part of '../../cipher_bird.dart';

/// FIPS profile MAC verification on CipherBird.
extension CipherBirdFipsHmacVerify on CipherBird {
  /// Constant-time HMAC check: true when [tag] is the HMAC of [data] under
  /// [key], false when it is not or an argument is malformed; throws a
  /// [CipherBirdException] when the fips layer is unavailable or fails.
  bool fipsHmacVerify(
    FipsHash hash,
    Uint8List key,
    Uint8List data,
    Uint8List tag,
  ) => _withNativeAll(
    [key, data, tag],
    (p) => _verified(
      _bind(
        'cipherbird_fips_hmac_verify',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Int32,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
              ),
              int Function(
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
              )
            >(s),
      )(hash.value, p[0], key.length, p[1], data.length, p[2], tag.length),
    ),
  );
}
