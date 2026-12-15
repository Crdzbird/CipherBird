part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedOpen on CipherBird {
  Uint8List sealedOpen(
    SealedTier tier,
    Uint8List envelope,
    Uint8List recipientSecret,
    Uint8List recipientPublic,
    Uint8List senderPublic, {
    Uint8List? aad,
    Uint8List? purpose,
  }) {
    final a = aad ?? Uint8List(0), u = purpose ?? Uint8List(0);
    return _withNativeAll(
      [envelope, recipientSecret, recipientPublic, senderPublic, a, u],
      (p) => _buf(
        (out) =>
            _bind(
              'cipherbird_sealed_open',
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
                      Pointer<Uint8>,
                      int,
                      Pointer<CipherBirdBuffer>,
                    )
                  >(s),
            )(
              tier.value,
              p[0],
              envelope.length,
              p[1],
              recipientSecret.length,
              p[2],
              recipientPublic.length,
              p[3],
              senderPublic.length,
              p[4],
              a.length,
              p[5],
              u.length,
              out,
            ),
      ),
    );
  }
}
