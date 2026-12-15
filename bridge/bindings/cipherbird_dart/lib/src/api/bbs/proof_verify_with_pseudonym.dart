part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsProofVerifyWithPseudonym on CipherBird {
  /// Verify a pseudonym-bound proof. [disclosedMessages]/[disclosedIndexes] are
  /// the COMBINED signer+committed disclosures (committed index j passed as j+L+1).
  bool bbsProofVerifyWithPseudonym(
    Uint8List publicKey,
    Uint8List proof,
    Uint8List header,
    Uint8List ph,
    Uint8List contextId,
    Uint8List pseudonym,
    int L,
    int lengthNymVector,
    List<Uint8List> disclosedMessages,
    List<int> disclosedIndexes,
  ) {
    final (mp, ml) = _toNativeList(disclosedMessages);
    final idx = _bbsU64(disclosedIndexes);
    try {
      return _withNativeAll(
        [publicKey, proof, header, ph, contextId, pseudonym],
        (p) => _verified(
          _bind(
            'cipherbird_bbs_proof_verify_with_pseudonym',
            (l, s) =>
                l.lookupFunction<
                  _BbsProofVerifyWithPseudonymNative,
                  _BbsProofVerifyWithPseudonymCall
                >(s),
          )(
            p[0],
            publicKey.length,
            p[1],
            proof.length,
            p[2],
            header.length,
            p[3],
            ph.length,
            p[4],
            contextId.length,
            p[5],
            pseudonym.length,
            L,
            lengthNymVector,
            mp,
            ml,
            disclosedMessages.length,
            idx,
            disclosedIndexes.length,
          ),
        ),
      );
    } finally {
      _freeNativeList(mp, ml, disclosedMessages.length);
      calloc.free(idx);
    }
  }
}
