part of '../../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrostAggregate on CipherBird {
  /// Aggregate signature shares into one 64-byte Ed25519 signature.
  Uint8List frostAggregate(
    Uint8List groupPublicKey,
    Uint8List msg,
    List<FrostCommitment> commitments,
    List<Uint8List> sigShares,
  ) {
    final flat = Uint8List(sigShares.length * 32);
    for (var i = 0; i < sigShares.length; i++) {
      flat.setAll(i * 32, sigShares[i]);
    }
    final (ids, hid, bnd) = _frostBufs(commitments);
    try {
      return _withNativeAll(
        [groupPublicKey, msg, flat],
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_frost_aggregate',
                (l, s) =>
                    l.lookupFunction<
                      Int32 Function(
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint16>,
                        Pointer<Uint8>,
                        Pointer<Uint8>,
                        Size,
                        Pointer<Uint8>,
                        Pointer<CipherBirdBuffer>,
                      ),
                      int Function(
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint16>,
                        Pointer<Uint8>,
                        Pointer<Uint8>,
                        int,
                        Pointer<Uint8>,
                        Pointer<CipherBirdBuffer>,
                      )
                    >(s),
              )(
                p[0],
                groupPublicKey.length,
                p[1],
                msg.length,
                ids,
                hid,
                bnd,
                commitments.length,
                p[2],
                out,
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
