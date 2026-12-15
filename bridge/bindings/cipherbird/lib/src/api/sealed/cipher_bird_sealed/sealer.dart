part of '../../../cipher_bird.dart';

/// Sealing a stream chunk by chunk.
extension CipherBirdSealedSealer on CipherBird {
  /// Starts a sealed stream to [recipientPublic] signed with [senderSecret];
  /// close the sealer when done.
  SealedStreamSealer sealedSealerBegin(
    SealedTier tier,
    Uint8List recipientPublic,
    Uint8List senderSecret, {
    Uint8List? purpose,
  }) {
    final u = purpose ?? Uint8List(0);
    final h = _withNativeAll(
      [recipientPublic, senderSecret, u],
      (p) => _handle(
        (out) =>
            _bind(
              'cipherbird_sealed_sealer_begin',
              (l, s) =>
                  l.lookupFunction<
                    _SealedSealerBeginNative,
                    _SealedSealerBeginCall
                  >(s),
            )(
              tier.value,
              p[0],
              recipientPublic.length,
              p[1],
              senderSecret.length,
              p[2],
              u.length,
              out,
            ),
      ),
    );
    return SealedStreamSealer._(this, h);
  }

  Uint8List _sealedSealerPreamble(Pointer<Void> h) => _buf(
    (out) => _bind(
      'cipherbird_sealed_sealer_preamble',
      (l, s) =>
          l.lookupFunction<
            _SealedSealerPreambleNative,
            _SealedSealerPreambleCall
          >(s),
    )(h, out),
  );

  Uint8List _sealedSealerPush(
    Pointer<Void> h,
    Uint8List chunk,
  ) => _withNativeBytes(
    chunk,
    (pc, n) => _buf(
      (out) => _bind(
        'cipherbird_sealed_sealer_push',
        (l, s) =>
            l.lookupFunction<_SealedSealerPushNative, _SealedSealerPushCall>(s),
      )(h, pc, n, out),
    ),
  );
}
