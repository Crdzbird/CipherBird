part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsPseudonymSecrets on CipherBird {
  /// Finalize nym_secrets = [proverNyms] with the last element +=
  /// [signerNymEntropy]. Returns concatenated 32-byte scalars.
  Uint8List bbsFinalizeNymSecrets(
    List<Uint8List> proverNyms,
    Uint8List signerNymEntropy,
  ) {
    final (pm, pl) = _toNativeList(proverNyms);
    try {
      return _withNativeBytes(
        signerNymEntropy,
        (e, n) => _buf(
          (out) => _bind(
            'cipherbird_bbs_finalize_nym_secrets',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Pointer<Uint8>>,
                    Pointer<Size>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Pointer<Uint8>>,
                    Pointer<Size>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(pm, pl, proverNyms.length, e, n, out),
        ),
      );
    } finally {
      _freeNativeList(pm, pl, proverNyms.length);
    }
  }

  /// Derive the deterministic pseudonym (48-byte compressed G1 point) for a
  /// context from the [nymSecrets].
  Uint8List bbsCalculatePseudonym(
    Uint8List contextId,
    List<Uint8List> nymSecrets,
  ) {
    final (nm, nl) = _toNativeList(nymSecrets);
    try {
      return _withNativeBytes(
        contextId,
        (c, n) => _buf(
          (out) => _bind(
            'cipherbird_bbs_calculate_pseudonym',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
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
                    Pointer<Pointer<Uint8>>,
                    Pointer<Size>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(c, n, nm, nl, nymSecrets.length, out),
        ),
      );
    } finally {
      _freeNativeList(nm, nl, nymSecrets.length);
    }
  }
}
