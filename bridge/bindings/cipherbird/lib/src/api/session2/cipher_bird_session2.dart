part of '../../cipher_bird.dart';

/// Session v2 prekeys on CipherBird.
extension CipherBirdSession2 on CipherBird {
  /// Responder: publicKey is the signed prekey bundle to publish, secretKey the 32-byte X-Wing seed to keep.
  KeyPairResult generateSession2Prekey(Uint8List responderSigSecret) =>
      _withNativeBytes(
        responderSigSecret,
        (sp, n) => _keyPair(
          (out) => _bind(
            'cipherbird_session2_generate_prekey',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdKeyPair>,
                  ),
                  int Function(Pointer<Uint8>, int, Pointer<CipherBirdKeyPair>)
                >(s),
          )(sp, n, out),
        ),
      );

  /// The X-Wing public key inside [bundle], after its signature verified against [responderSigPublic].
  Uint8List verifySession2Prekey(
    Uint8List bundle,
    Uint8List responderSigPublic,
  ) => _withNativeAll(
    [bundle, responderSigPublic],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_session2_verify_prekey',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], bundle.length, p[1], responderSigPublic.length, out),
    ),
  );

  /// The initiator identity a handshake claims, before verification. Look the expected identity up with it; never trust it.
  Uint8List claimedSession2Initiator(Uint8List handshake) => _withNativeBytes(
    handshake,
    (hp, n) => _buf(
      (out) => _bind(
        'cipherbird_session2_claimed_initiator',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(hp, n, out),
    ),
  );
}
