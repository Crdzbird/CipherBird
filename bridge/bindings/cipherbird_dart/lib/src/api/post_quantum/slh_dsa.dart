part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdSlhDsa on CipherBird {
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
