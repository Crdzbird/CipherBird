part of '../../../cipher_bird.dart';

/// Session v2 initiation on CipherBird.
extension CipherBirdSession2Initiate on CipherBird {
  /// Initiator: verify [bundle] against [responderSigPublic], key to it and sign the handshake with the initiator identity.
  Session2 initiateSession2(
    Uint8List bundle,
    Uint8List responderSigPublic,
    Uint8List initiatorSigPublic,
    Uint8List initiatorSigSecret,
  ) => _withNativeAll(
    [bundle, responderSigPublic, initiatorSigPublic, initiatorSigSecret],
    (p) => Session2._(
      this,
      _handle(
        (out) =>
            _bind(
              'cipherbird_session2_initiate',
              (l, s) =>
                  l.lookupFunction<
                    Int32 Function(
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Pointer<Void>>,
                    ),
                    int Function(
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Pointer<Void>>,
                    )
                  >(s),
            )(
              p[0],
              bundle.length,
              p[1],
              responderSigPublic.length,
              p[2],
              initiatorSigPublic.length,
              p[3],
              initiatorSigSecret.length,
              out,
            ),
      ),
    ),
  );
}
