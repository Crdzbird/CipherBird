part of '../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrost on CipherBird {
  /// Trusted-dealer split: any [t] of [n] shares can sign. Share i (0-based) has
  /// FROST identifier i+1. Output verifies with standard Ed25519 verification.
  FrostKeyGen frostKeygen(int n, int t) => _frostOwnedOut(
    'cipherbird_frost_keygen_free',
    calloc<CipherBirdFrostKeyGen>(),
    (out) => _bind(
      'cipherbird_frost_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Uint16, Uint16, Pointer<CipherBirdFrostKeyGen>),
            int Function(int, int, Pointer<CipherBirdFrostKeyGen>)
          >(s),
    )(n, t, out),
    (o) => _frostKeyGenOf(o.ref),
  );

  FrostKeyGen _frostKeyGenOf(CipherBirdFrostKeyGen kg) {
    final secs = _frostCopy(kg.secretShares);
    final pubs = _frostCopy(kg.publicShares);
    final secretShares = <Uint8List>[];
    final publicShares = <Uint8List>[];
    for (var i = 0; i < kg.count; i++) {
      secretShares.add(Uint8List.sublistView(secs, i * 32, i * 32 + 32));
      publicShares.add(Uint8List.sublistView(pubs, i * 32, i * 32 + 32));
    }
    return FrostKeyGen(
      _frostCopy(kg.groupPublicKey),
      secretShares,
      publicShares,
    );
  }

  /// Round 1: fresh random nonce pair + public commitment for a share. Keep the
  /// returned nonces secret; publish the commitment.
  (FrostNonces, FrostCommitment) frostCommit(
    Uint8List shareSecret,
    int identifier,
  ) => _withNativeBytes(
    shareSecret,
    (ps, n) => _frostCommitOut(
      (out) => _bind(
        'cipherbird_frost_commit',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Uint16,
                Pointer<CipherBirdFrostCommit>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                int,
                Pointer<CipherBirdFrostCommit>,
              )
            >(s),
      )(ps, n, identifier, out),
      identifier,
    ),
  );
}
