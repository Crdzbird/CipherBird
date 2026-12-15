part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsVerify on CipherBird {
  /// Verify a signature over a vector of messages.
  bool bbsVerify(
    Uint8List publicKey,
    Uint8List signature,
    Uint8List header,
    List<Uint8List> messages,
  ) {
    final (mp, ml) = _toNativeList(messages);
    try {
      return _withNativeAll(
        [publicKey, signature, header],
        (p) => _verified(
          _bind(
            'cipherbird_bbs_verify',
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
                  )
                >(s),
          )(
            p[0],
            publicKey.length,
            p[1],
            signature.length,
            p[2],
            header.length,
            mp,
            ml,
            messages.length,
          ),
        ),
      );
    } finally {
      _freeNativeList(mp, ml, messages.length);
    }
  }
}
