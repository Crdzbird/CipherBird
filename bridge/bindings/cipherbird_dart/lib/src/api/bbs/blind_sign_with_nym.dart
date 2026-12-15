part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsBlindSignWithNym on CipherBird {
  /// Blind-sign over the commitment + signer [messages], folding
  /// [signerNymEntropy] into the last nym slot. Returns an 80-byte signature.
  Uint8List bbsBlindSignWithNym(
    Uint8List secretKey,
    Uint8List publicKey,
    Uint8List commitmentWithProof,
    Uint8List header,
    List<Uint8List> messages,
    Uint8List signerNymEntropy,
    int lengthNymVector,
  ) {
    final (mp, ml) = _toNativeList(messages);
    try {
      return _withNativeAll(
        [secretKey, publicKey, commitmentWithProof, header, signerNymEntropy],
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_bbs_blind_sign_with_nym',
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
                        Pointer<Uint8>,
                        Size,
                        Uint64,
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
                        Pointer<Uint8>,
                        int,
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
                commitmentWithProof.length,
                p[3],
                header.length,
                mp,
                ml,
                messages.length,
                p[4],
                signerNymEntropy.length,
                lengthNymVector,
                out,
              ),
        ),
      );
    } finally {
      _freeNativeList(mp, ml, messages.length);
    }
  }
}
