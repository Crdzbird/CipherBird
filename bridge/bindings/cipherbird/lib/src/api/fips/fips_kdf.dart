part of '../../cipher_bird.dart';

/// FIPS profile key derivation on CipherBird.
extension CipherBirdFipsKdf on CipherBird {
  /// HKDF extract-and-expand (SP 800-56C r2).
  Uint8List fipsHkdf(
    FipsHash hash,
    Uint8List ikm,
    int outLen, {
    Uint8List? salt,
    Uint8List? info,
  }) => _withNativeAll(
    [ikm, salt ?? Uint8List(0), info ?? Uint8List(0)],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_fips_hkdf',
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
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            hash.value,
            p[0],
            ikm.length,
            p[1],
            salt?.length ?? 0,
            p[2],
            info?.length ?? 0,
            outLen,
            out,
          ),
    ),
  );
}
