part of '../../../cipher_bird.dart';

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH) methods on CipherBird.
extension CipherBirdOpaqueServerRespond on CipherBird {
  /// Server login step 1; returns {ke2, serverState}.
  OpaqueKe2 opaqueServerRespond(
    Uint8List context,
    Uint8List serverPrivateKey,
    Uint8List serverPublicKey,
    Uint8List record,
    Uint8List credentialIdentifier,
    Uint8List oprfSeed,
    Uint8List ke1, {
    Uint8List? serverIdentity,
    Uint8List? clientIdentity,
  }) {
    final d = [
      context,
      serverPrivateKey,
      serverPublicKey,
      record,
      credentialIdentifier,
      oprfSeed,
      ke1,
      serverIdentity ?? Uint8List(0),
      clientIdentity ?? Uint8List(0),
    ];
    return _withNativeAll(
      d,
      (p) => _frostOwnedOut(
        'cipherbird_opaque_ke2_free',
        calloc<CipherBirdOpaqueKe2>(),
        (out) =>
            _bind(
              'cipherbird_opaque_server_respond',
              (l, s) =>
                  l.lookupFunction<
                    _OpaqueServerRespondC,
                    _OpaqueServerRespondDart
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
              p[5],
              d[5].length,
              p[6],
              d[6].length,
              p[7],
              d[7].length,
              p[8],
              d[8].length,
              out,
            ),
        (o) => OpaqueKe2(_frostCopy(o.ref.ke2), _frostCopy(o.ref.serverState)),
      ),
    );
  }
}
