part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedSeal on CipherBird {
  Uint8List sealedSeal(
    SealedTier tier,
    Uint8List pt,
    Uint8List recipientPublic,
    Uint8List senderSecret, {
    Uint8List? aad,
    Uint8List? purpose,
  }) {
    final a = aad ?? Uint8List(0), u = purpose ?? Uint8List(0);
    return _withNativeAll(
      [pt, recipientPublic, senderSecret, a, u],
      (p) => _buf(
        (out) =>
            _bind(
              'cipherbird_sealed_seal',
              (l, s) =>
                  l.lookupFunction<
                    Int32 Function(
                      Int32,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<Uint8>,
                      Size,
                      Pointer<CipherBirdBuffer>,
                    ),
                    int Function(
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<Uint8>,
                      int,
                      Pointer<CipherBirdBuffer>,
                    )
                  >(s),
            )(
              tier.value,
              p[0],
              pt.length,
              p[1],
              recipientPublic.length,
              p[2],
              senderSecret.length,
              p[3],
              a.length,
              p[4],
              u.length,
              out,
            ),
      ),
    );
  }
}
