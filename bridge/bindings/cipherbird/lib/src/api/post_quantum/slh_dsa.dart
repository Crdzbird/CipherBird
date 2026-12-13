part of '../../cipher_bird.dart';

/// PostQuantum operations.
extension CipherBirdSlhDsa on CipherBird {
  KeyPairResult slhDsaKeygen(SlhDsaLevel level, SlhDsaHash hash) =>
      _extractKeyPair(
        _bind(
          'cipherbird_slh_dsa_keygen',
          (l, s) =>
              l.lookupFunction<
                CipherBirdKeyPair Function(Int32, Int32),
                CipherBirdKeyPair Function(int, int)
              >(s),
        )(level.value, hash.value),
      );

  Uint8List slhDsaSign(
    Uint8List msg,
    Uint8List secretKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) {
    final mp = _toNative(msg), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_slh_dsa_sign',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                  Int32,
                  Int32,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                  int,
                  int,
                )
              >(s),
        )(mp, msg.length, sp, secretKey.length, level.value, hash.value),
      );
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sp != nullptr) calloc.free(sp);
    }
  }
}
