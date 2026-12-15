part of '../../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrostSign on CipherBird {
  /// Round 2: this participant's 32-byte signature share. [commitments] is the
  /// full round-1 set from every participating signer (including self).
  Uint8List frostSign(
    int identifier,
    Uint8List shareSecret,
    Uint8List groupPublicKey,
    FrostNonces nonces,
    Uint8List msg,
    List<FrostCommitment> commitments,
  ) {
    final d = [shareSecret, groupPublicKey, nonces.hiding, nonces.binding, msg];
    final (ids, hid, bnd) = _frostBufs(commitments);
    try {
      return _withNativeAll(
        d,
        (p) => _buf(
          (out) =>
              _bind(
                'cipherbird_frost_sign',
                (l, s) => l.lookupFunction<_FrostSignNative, _FrostSignCall>(s),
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
                ids,
                hid,
                bnd,
                commitments.length,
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

typedef _FrostSignNative =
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
      Pointer<Uint16>,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _FrostSignCall =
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
      Pointer<Uint16>,
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );
