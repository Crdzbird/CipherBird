part of '../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealed on CipherBird {
  /// Generate a party's recipient (KEM) + sender (signature) keypairs.
  Identity newIdentity(SealedTier tier) {
    final r = _keyPair(
      (out) => _bind(
        'cipherbird_sealed_generate_recipient',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Int32, Pointer<CipherBirdKeyPair>),
              int Function(int, Pointer<CipherBirdKeyPair>)
            >(s),
      )(tier.value, out),
    );
    final s = _keyPair(
      (out) => _bind(
        'cipherbird_sealed_generate_sender',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Int32, Pointer<CipherBirdKeyPair>),
              int Function(int, Pointer<CipherBirdKeyPair>)
            >(s),
      )(tier.value, out),
    );
    return Identity(
      this,
      tier,
      r.publicKey,
      r.secretKey,
      s.publicKey,
      s.secretKey,
    );
  }

  /// Read an envelope's public header without any key. Null if unrecognizable.
  SealedInfo? sealedInspect(Uint8List envelope) => _withNativeBytes(envelope, (
    pe,
    n,
  ) {
    final out = calloc<CipherBirdSealedInfo>();
    try {
      final status = _bind(
        'cipherbird_sealed_inspect',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdSealedInfo>,
              ),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdSealedInfo>)
            >(s),
      )(pe, n, out);
      if (!_verified(status)) {
        return null;
      }
      final info = out.ref;
      final fp = Uint8List(16);
      for (var i = 0; i < 16; i++) {
        fp[i] = info.fingerprint[i];
      }
      return SealedInfo(
        version: info.version,
        suite: SealedTier.fromSuiteId(info.suite),
        streaming: info.streaming == 1,
        fingerprint: fp,
        kemCiphertextLen: info.kemCiphertextLen,
      );
    } finally {
      calloc.free(out);
    }
  });

  /// Whether the envelope is addressed to recipientPublic (fingerprint match).
  bool sealedAddressedTo(Uint8List envelope, Uint8List recipientPublic) =>
      _withNativeAll(
        [envelope, recipientPublic],
        (p) => _verified(
          _bind(
            'cipherbird_sealed_addressed_to',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size),
                  int Function(Pointer<Uint8>, int, Pointer<Uint8>, int)
                >(s),
          )(p[0], envelope.length, p[1], recipientPublic.length),
        ),
      );
}
