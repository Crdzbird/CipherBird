part of '../../../cipher_bird.dart';

/// Session v2 acceptance on CipherBird.
extension CipherBirdSession2Accept on CipherBird {
  /// Responder: accept [handshake] only from [expectedInitiatorSigPublic], with the prekey bundle and its seed and the responder identity.
  Session2 acceptSession2(
    Uint8List handshake,
    Uint8List bundle,
    Uint8List prekeySecret,
    Uint8List responderSigPublic,
    Uint8List responderSigSecret,
    Uint8List expectedInitiatorSigPublic,
  ) => _withNativeAll(
    [
      handshake,
      bundle,
      prekeySecret,
      responderSigPublic,
      responderSigSecret,
      expectedInitiatorSigPublic,
    ],
    (p) => Session2._(
      this,
      _handle(
        (out) =>
            _bind(
              'cipherbird_session2_accept',
              (l, s) =>
                  l.lookupFunction<_Session2AcceptNative, _Session2AcceptCall>(
                    s,
                  ),
            )(
              p[0],
              handshake.length,
              p[1],
              bundle.length,
              p[2],
              prekeySecret.length,
              p[3],
              responderSigPublic.length,
              p[4],
              responderSigSecret.length,
              p[5],
              expectedInitiatorSigPublic.length,
              out,
            ),
      ),
    ),
  );
}
