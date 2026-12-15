part of '../../cipher_bird.dart';

/// FIPS profile HPKE sealing on CipherBird.
extension CipherBirdFipsHpkeP256Seal on CipherBird {
  /// One-shot HPKE base mode to [recipientPublic]. Returns (enc, ciphertext).
  (Uint8List, Uint8List) fipsHpkeP256Seal(
    Uint8List recipientPublic,
    Uint8List plaintext, {
    Uint8List? info,
    Uint8List? aad,
  }) {
    final encOut = calloc<CipherBirdBuffer>();
    try {
      final ct = _withNativeAll(
        [recipientPublic, info ?? Uint8List(0), aad ?? Uint8List(0), plaintext],
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_fips_hpke_p256_seal',
                (l, s) =>
                    l.lookupFunction<
                      Int32 Function(
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<CipherBirdBuffer>,
                        Pointer<CipherBirdBuffer>,
                      ),
                      int Function(
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<CipherBirdBuffer>,
                        Pointer<CipherBirdBuffer>,
                      )
                    >(s),
              )(
                p[0],
                recipientPublic.length,
                p[1],
                info?.length ?? 0,
                p[2],
                aad?.length ?? 0,
                p[3],
                plaintext.length,
                encOut,
                out,
              ),
        ),
      );
      return (_copyBuf(encOut.ref), ct);
    } finally {
      calloc.free(encOut);
    }
  }
}
