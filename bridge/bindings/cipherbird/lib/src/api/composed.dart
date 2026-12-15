part of '../cipher_bird.dart';

/// Composed seal/open operations on CipherBird.
extension CipherBirdComposed on CipherBird {
  /// FEC-encode [data] under [scheme]. Apply before embedding when the carrier
  /// may be degraded in transit.
  Uint8List fecEncode(Uint8List data, FecScheme scheme) => _withNativeBytes(
    data,
    (d, n) => _buf(
      (out) => _bind(
        'cipherbird_fec_encode',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Int32,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(Pointer<Uint8>, int, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(d, n, scheme.value, out),
    ),
  );

  /// FEC-decode [data], recovering [originalLength] bytes. [scheme] and
  /// [originalLength] must match what [fecEncode] was given.
  Uint8List fecDecode(Uint8List data, FecScheme scheme, int originalLength) =>
      _withNativeBytes(
        data,
        (d, n) => _buf(
          (out) => _bind(
            'cipherbird_fec_decode',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Int32,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    int,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(d, n, scheme.value, originalLength, out),
        ),
      );
}
