part of '../../cipher_bird.dart';

/// SLH-DSA (FIPS 205) stateless hash-based signatures: keys and signing.
extension CipherBirdSlhDsa on CipherBird {
  /// A fresh SLH-DSA key pair for [level] and [hash].
  KeyPairResult slhDsaKeygen(SlhDsaLevel level, SlhDsaHash hash) => _keyPair(
    (out) => _bind(
      'cipherbird_slh_dsa_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Int32, Int32, Pointer<CipherBirdKeyPair>),
            int Function(int, int, Pointer<CipherBirdKeyPair>)
          >(s),
    )(level.value, hash.value, out),
  );

  /// Signs [msg] with a [secretKey] of the same [level] and [hash].
  Uint8List slhDsaSign(
    Uint8List msg,
    Uint8List secretKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) => _withNativeAll(
    [msg, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_slh_dsa_sign',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Int32,
                Int32,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                int,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], msg.length, p[1], secretKey.length, level.value, hash.value, out),
    ),
  );
}
