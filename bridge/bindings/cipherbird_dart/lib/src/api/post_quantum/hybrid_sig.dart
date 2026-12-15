part of '../../cipher_bird.dart';

/// The Ed25519 plus ML-DSA-65 hybrid signature: a forgery needs both broken.
extension CipherBirdHybridSig on CipherBird {
  /// Whether [sig] over [msg] holds under [publicKey] (both halves); false for a bad signature
  /// or a key or signature of the wrong size.
  bool hybridSigVerify(Uint8List msg, Uint8List sig, Uint8List publicKey) =>
      _withNativeAll(
        [msg, sig, publicKey],
        (p) => _verified(
          _bind(
            'cipherbird_hybrid_sig_verify',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                  )
                >(s),
          )(p[0], msg.length, p[1], sig.length, p[2], publicKey.length),
        ),
      );

  /// A fresh hybrid signing key pair.
  KeyPairResult hybridSigKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_hybrid_sig_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// Signs [msg] with the hybrid [secretKey].
  Uint8List hybridSigSign(Uint8List msg, Uint8List secretKey) => _withNativeAll(
    [msg, secretKey],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_hybrid_sig_sign',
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
      )(p[0], msg.length, p[1], secretKey.length, out),
    ),
  );
}
