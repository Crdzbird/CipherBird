part of '../../cipher_bird.dart';

/// Session (ratchet) methods on CipherBird.
extension CipherBirdSession on CipherBird {
  /// Responder: generate a prekey (hybrid-KEM keypair). Publish publicKey.
  KeyPairResult generateSessionPrekey() => _keyPair(
    (out) => _bind(
      'cipherbird_session_generate_prekey',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// Initiator: start a session to the responder's prekey public key.
  Session initiateSession(Uint8List responderPrekeyPublic) => _withNativeBytes(
    responderPrekeyPublic,
    (pp, n) => Session._(
      this,
      _handle(
        (out) => _bind(
          'cipherbird_session_initiate',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Void>>),
                int Function(Pointer<Uint8>, int, Pointer<Pointer<Void>>)
              >(s),
        )(pp, n, out),
      ),
    ),
  );
}
