part of '../../cipher_bird.dart';

/// FIPS profile password derivation and randomness on CipherBird.
extension CipherBirdFipsPbkdf2 on CipherBird {
  /// PBKDF2 (SP 800-132): salt at least 16 bytes, iterations at least 1000.
  Uint8List fipsPbkdf2(
    FipsHash hash,
    Uint8List password,
    Uint8List salt, {
    int iterations = 600000,
    int outLen = 32,
  }) => _withNativeAll(
    [password, salt],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_fips_pbkdf2',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Int32,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Uint32,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    int,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            hash.value,
            p[0],
            password.length,
            p[1],
            salt.length,
            iterations,
            outLen,
            out,
          ),
    ),
  );

  /// Bytes from the module DRBG.
  Uint8List fipsRandom(int n) => _buf(
    (out) => _bind(
      'cipherbird_fips_random',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Size, Pointer<CipherBirdBuffer>),
            int Function(int, Pointer<CipherBirdBuffer>)
          >(s),
    )(n, out),
  );
}
