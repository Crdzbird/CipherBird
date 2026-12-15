part of '../../../cipher_bird.dart';

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH) methods on CipherBird.
extension CipherBirdOpaqueClientFinish on CipherBird {
  /// Client login step 2: authenticate server; returns {ke3, sessionKey, exportKey}.
  /// Throws on a wrong password / server authentication failure.
  OpaqueKe3 opaqueClientFinish(
    Uint8List clientState,
    Uint8List ke2,
    Uint8List context, {
    Uint8List? serverIdentity,
    Uint8List? clientIdentity,
  }) {
    final d = [
      clientState,
      ke2,
      context,
      serverIdentity ?? Uint8List(0),
      clientIdentity ?? Uint8List(0),
    ];
    return _withNativeAll(
      d,
      (p) => _frostOwnedOut(
        'cipherbird_opaque_ke3_free',
        calloc<CipherBirdOpaqueKe3>(),
        (out) =>
            _bind(
              'cipherbird_opaque_client_finish',
              (l, s) =>
                  l.lookupFunction<
                    _OpaqueFiveInNative<CipherBirdOpaqueKe3>,
                    _OpaqueFiveInCall<CipherBirdOpaqueKe3>
                  >(s),
            )(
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
              out,
            ),
        (o) => OpaqueKe3(
          _frostCopy(o.ref.ke3),
          _frostCopy(o.ref.sessionKey),
          _frostCopy(o.ref.exportKey),
        ),
      ),
    );
  }
}
