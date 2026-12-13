part of '../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrost on CipherBird {
  /// Trusted-dealer split: any [t] of [n] shares can sign. Share i (0-based) has
  /// FROST identifier i+1. Output verifies with standard Ed25519 verification.
  FrostKeyGen frostKeygen(int n, int t) {
    final kg = _lib
        .lookupFunction<
          CipherBirdFrostKeyGen Function(Uint16, Uint16),
          CipherBirdFrostKeyGen Function(int, int)
        >('cipherbird_frost_keygen')(n, t);
    if (kg.error != nullptr) {
      final m = kg.error.toDartString();
      _frostKeygenFree(kg);
      throw Exception(m);
    }
    final count = kg.count;
    final gpk = _frostCopy(kg.groupPublicKey);
    final secs = _frostCopy(kg.secretShares);
    final pubs = _frostCopy(kg.publicShares);
    _frostKeygenFree(kg);
    final secretShares = <Uint8List>[];
    final publicShares = <Uint8List>[];
    for (var i = 0; i < count; i++) {
      secretShares.add(Uint8List.sublistView(secs, i * 32, i * 32 + 32));
      publicShares.add(Uint8List.sublistView(pubs, i * 32, i * 32 + 32));
    }
    return FrostKeyGen(gpk, secretShares, publicShares);
  }

  void _frostKeygenFree(CipherBirdFrostKeyGen kg) {
    final p = calloc<CipherBirdFrostKeyGen>();
    p.ref.groupPublicKey.data = kg.groupPublicKey.data;
    p.ref.groupPublicKey.len = kg.groupPublicKey.len;
    p.ref.secretShares.data = kg.secretShares.data;
    p.ref.secretShares.len = kg.secretShares.len;
    p.ref.publicShares.data = kg.publicShares.data;
    p.ref.publicShares.len = kg.publicShares.len;
    p.ref.count = kg.count;
    p.ref.error = kg.error;
    _bind(
      'cipherbird_frost_keygen_free',
      (l, s) =>
          l.lookupFunction<
            Void Function(Pointer<CipherBirdFrostKeyGen>),
            void Function(Pointer<CipherBirdFrostKeyGen>)
          >(s),
    )(p);
    calloc.free(p);
  }

  /// Round 1: fresh random nonce pair + public commitment for a share. Keep the
  /// returned nonces secret; publish the commitment.
  (FrostNonces, FrostCommitment) frostCommit(
    Uint8List shareSecret,
    int identifier,
  ) {
    final ps = _toNative(shareSecret);
    try {
      final c = _lib
          .lookupFunction<
            CipherBirdFrostCommit Function(Pointer<Uint8>, Size, Uint16),
            CipherBirdFrostCommit Function(Pointer<Uint8>, int, int)
          >('cipherbird_frost_commit')(ps, shareSecret.length, identifier);
      return _frostCommitOut(c, identifier);
    } finally {
      if (ps != nullptr) calloc.free(ps);
    }
  }
}
