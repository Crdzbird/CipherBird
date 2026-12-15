part of '../../../cipher_bird.dart';

/// Opening a sealed stream chunk by chunk.
extension CipherBirdSealedOpener on CipherBird {
  /// Starts opening the stream whose [preamble] came from
  /// [SealedStreamSealer.preamble]; close the opener when done.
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
    return SealedStreamOpener._(this, h);
  }
}
