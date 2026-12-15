part of '../../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbsScalars on CipherBird {
  /// Deterministically map (msg, dst) to a canonical scalar in [0, r) - the BBS
  /// hash_to_scalar primitive. Use for a stable per-holder nym seed:
  /// nymSeed = bbsHashToScalar(memberSecret, dst).
  Uint8List bbsHashToScalar(Uint8List msg, Uint8List dst) => _withNativeAll(
    [msg, dst],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_bbs_hash_to_scalar',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], msg.length, p[1], dst.length, out),
    ),
  );

  /// A fresh cryptographically-random canonical scalar in [0, r) (32 bytes BE).
  Uint8List bbsRandomScalar() => _buf(
    (out) => _bind(
      'cipherbird_bbs_random_scalar',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdBuffer>),
            int Function(Pointer<CipherBirdBuffer>)
          >(s),
    )(out),
  );
}
