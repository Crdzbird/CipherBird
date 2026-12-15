part of '../../../cipher_bird.dart';

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH) methods on CipherBird.
extension CipherBirdOpaqueServerFinish on CipherBird {
  /// Server login step 2: verify KE3, returning the session key (throws on failure).
  Uint8List opaqueServerFinish(Uint8List serverState, Uint8List ke3) =>
      _withNativeAll(
        [serverState, ke3],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_opaque_server_finish',
            (l, s) =>
                l.lookupFunction<
                  _OpaqueServerFinishNative,
                  _OpaqueServerFinishCall
                >(s),
          )(p[0], serverState.length, p[1], ke3.length, out),
        ),
      );
}
