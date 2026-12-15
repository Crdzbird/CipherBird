part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsProofGen on CipherBird {
  /// Derive a selective-disclosure proof. `messages` is the FULL signed vector;
  /// `disclosedIndexes` (0-based) selects which to reveal.
  Uint8List bbsProofGen(
    Uint8List publicKey,
    Uint8List signature,
    Uint8List header,
    Uint8List ph,
    List<Uint8List> messages,
    List<int> disclosedIndexes,
  ) {
    final (mp, ml) = _toNativeList(messages);
    final idx = _bbsU64(disclosedIndexes);
    try {
      return _withNativeAll(
        [publicKey, signature, header, ph],
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_bbs_proof_gen',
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
                        Pointer<Pointer<Uint8>>,
                        Pointer<Size>,
                        Size,
                        Pointer<Uint64>,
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
                        Pointer<Uint8>,
                        int,
                        Pointer<Pointer<Uint8>>,
                        Pointer<Size>,
                        int,
                        Pointer<Uint64>,
                        int,
                        Pointer<CipherBirdBuffer>,
                      )
                    >(s),
              )(
                p[0],
                publicKey.length,
                p[1],
                signature.length,
                p[2],
                header.length,
                p[3],
                ph.length,
                mp,
                ml,
                messages.length,
                idx,
                disclosedIndexes.length,
                out,
              ),
        ),
      );
    } finally {
      _freeNativeList(mp, ml, messages.length);
      calloc.free(idx);
    }
  }
}
