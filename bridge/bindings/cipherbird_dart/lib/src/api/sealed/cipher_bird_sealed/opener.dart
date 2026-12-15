part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedOpener on CipherBird {
  SealedStreamOpener sealedOpenerBegin(
    SealedTier tier,
    Uint8List preamble,
    Uint8List recipientSecret,
    Uint8List recipientPublic,
    Uint8List senderPublic, {
    Uint8List? purpose,
  }) {
    final u = purpose ?? Uint8List(0);
    final h = _withNativeAll(
      [preamble, recipientSecret, recipientPublic, senderPublic, u],
      (p) => _handle(
        (out) =>
            _bind(
              'cipherbird_sealed_opener_begin',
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
                      Pointer<Pointer<Void>>,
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
                      Pointer<Pointer<Void>>,
                    )
                  >(s),
            )(
              tier.value,
              p[0],
              preamble.length,
              p[1],
              recipientSecret.length,
              p[2],
              recipientPublic.length,
              p[3],
              senderPublic.length,
              p[4],
              u.length,
              out,
            ),
      ),
    );
    return SealedStreamOpener(this, h);
  }
}
