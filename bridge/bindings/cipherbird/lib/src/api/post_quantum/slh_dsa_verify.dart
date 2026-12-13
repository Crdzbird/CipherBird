part of '../../cipher_bird.dart';

extension CipherBirdSlhDsaVerify on CipherBird {
  bool slhDsaVerify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) {
    final mp = _toNative(msg), sgp = _toNative(sig), pp = _toNative(publicKey);
    try {
      return _bind(
            'cipherbird_slh_dsa_verify',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Int32,
                    Int32,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    int,
                    int,
                  )
                >(s),
          )(
            mp,
            msg.length,
            sgp,
            sig.length,
            pp,
            publicKey.length,
            level.value,
            hash.value,
          ) ==
          1;
    } finally {
      if (mp != nullptr) calloc.free(mp);
      if (sgp != nullptr) calloc.free(sgp);
      if (pp != nullptr) calloc.free(pp);
    }
  }
}
