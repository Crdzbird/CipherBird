part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsSign on CipherBird {
  /// Sign a vector of messages; returns 80-byte signature.
  Uint8List bbsSign(
    Uint8List secretKey,
    Uint8List publicKey,
    Uint8List header,
    List<Uint8List> messages,
  ) {
    final (mp, ml) = _toNativeList(messages);
    try {
      return _withNativeAll(
        [secretKey, publicKey, header],
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_bbs_sign',
                (l, s) =>
                    l.lookupFunction<
                      Int32 Function(
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Pointer<Uint8>>,
                        Pointer<Size>,
                        Size,
                        Pointer<CipherBirdBuffer>,
                      ),
                      int Function(
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<Pointer<Uint8>>,
                        Pointer<Size>,
                        int,
                        Pointer<CipherBirdBuffer>,
                      )
                    >(s),
              )(
                p[0],
                secretKey.length,
                p[1],
                publicKey.length,
                p[2],
                header.length,
                mp,
                ml,
                messages.length,
                out,
              ),
        ),
      );
    } finally {
      _freeNativeList(mp, ml, messages.length);
    }
  }
}
