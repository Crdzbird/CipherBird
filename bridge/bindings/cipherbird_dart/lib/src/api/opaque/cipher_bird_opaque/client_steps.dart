part of '../../../cipher_bird.dart';

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH) methods on CipherBird.
extension CipherBirdOpaqueClientSteps on CipherBird {
  /// Client registration step 2; returns {record, exportKey}.
  OpaqueRecord opaqueFinalizeRequest(
    Uint8List password,
    Uint8List blind,
    Uint8List response, {
    Uint8List? serverIdentity,
    Uint8List? clientIdentity,
  }) {
    final d = [
      password,
      blind,
      response,
      serverIdentity ?? Uint8List(0),
      clientIdentity ?? Uint8List(0),
    ];
    return _withNativeAll(
      d,
      (p) => _frostOwnedOut(
        'cipherbird_opaque_record_free',
        calloc<CipherBirdOpaqueRecord>(),
        (out) =>
            _bind(
              'cipherbird_opaque_finalize_request',
              (l, s) =>
                  l.lookupFunction<
                    _OpaqueFiveInNative<CipherBirdOpaqueRecord>,
                    _OpaqueFiveInCall<CipherBirdOpaqueRecord>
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
        (o) =>
            OpaqueRecord(_frostCopy(o.ref.record), _frostCopy(o.ref.exportKey)),
      ),
    );
  }

  /// Client login step 1; returns {ke1, clientState}.
  OpaqueKe1 opaqueClientInit(Uint8List password) => _withNativeBytes(
    password,
    (p, n) => _frostOwnedOut(
      'cipherbird_opaque_ke1_free',
      calloc<CipherBirdOpaqueKe1>(),
      (out) => _bind(
        'cipherbird_opaque_client_init',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdOpaqueKe1>,
              ),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdOpaqueKe1>)
            >(s),
      )(p, n, out),
      (o) => OpaqueKe1(_frostCopy(o.ref.ke1), _frostCopy(o.ref.clientState)),
    ),
  );
}
