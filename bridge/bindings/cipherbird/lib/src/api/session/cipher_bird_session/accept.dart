part of '../../../cipher_bird.dart';

/// Session (ratchet) methods on CipherBird.
extension CipherBirdSessionAccept on CipherBird {
  /// Responder: accept a handshake with your prekey (public + secret).
  Session acceptSession(
    Uint8List handshake,
    Uint8List prekeyPublic,
    Uint8List prekeySecret,
  ) => _withNativeAll(
    [handshake, prekeyPublic, prekeySecret],
    (p) => Session._(
      this,
      _handle(
        (out) =>
            _bind(
              'cipherbird_session_accept',
              (l, s) =>
                  l.lookupFunction<
                    Int32 Function(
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
                      Pointer<Pointer<Void>>,
                    )
                  >(s),
            )(
              p[0],
              handshake.length,
              p[1],
              prekeyPublic.length,
              p[2],
              prekeySecret.length,
              out,
            ),
      ),
    ),
  );

  Uint8List _sessionHandshake(Pointer<Void> h) => _buf(
    (out) => _bind(
      'cipherbird_session_handshake',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>),
            int Function(Pointer<Void>, Pointer<CipherBirdBuffer>)
          >(s),
    )(h, out),
  );
}
