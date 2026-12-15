part of '../../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrostVerifyShare on CipherBird {
  /// Verify one participant's signature share against its public share.
  bool frostVerifyShare(
    int identifier,
    Uint8List publicShare,
    Uint8List sigShare,
    FrostCommitment commitment,
    Uint8List groupPublicKey,
    Uint8List msg,
    List<FrostCommitment> commitments,
  ) {
    final d = [
      publicShare,
      sigShare,
      commitment.hiding,
      commitment.binding,
      groupPublicKey,
      msg,
    ];
    final (ids, hid, bnd) = _frostBufs(commitments);
    try {
      return _withNativeAll(
        d,
        (p) => _verified(
          _bind(
            'cipherbird_frost_verify_share',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Uint16,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint16>,
                    Pointer<Uint8>,
                    Pointer<Uint8>,
                    Size,
                  ),
                  int Function(
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint16>,
                    Pointer<Uint8>,
                    Pointer<Uint8>,
                    int,
                  )
                >(s),
          )(
            identifier,
            p[0],
            d[0].length,
            p[1],
            d[1].length,
            p[2],
            d[2].length,
            p[3],
            d[3].length,
            p[4],
            d[4].length,
            p[5],
            d[5].length,
            ids,
            hid,
            bnd,
            commitments.length,
          ),
        ),
      );
    } finally {
      calloc.free(ids);
      calloc.free(hid);
      calloc.free(bnd);
    }
  }
}
