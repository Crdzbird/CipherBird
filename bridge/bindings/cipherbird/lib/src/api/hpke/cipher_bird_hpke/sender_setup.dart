part of '../../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpkeSenderSetup on CipherBird {
  /// Sender key schedule (any mode). Returns the KEM encapsulation + context.
  HpkeSender hpkeSetupS(
    HpkeKdf kdf,
    HpkeAead aead,
    HpkeMode mode,
    Uint8List recipientPublic,
    Uint8List info, {
    Uint8List? psk,
    Uint8List? pskId,
    Uint8List? senderSecret,
  }) {
    final d = [
      recipientPublic,
      info,
      psk ?? Uint8List(0),
      pskId ?? Uint8List(0),
      senderSecret ?? Uint8List(0),
    ];
    return _withNativeAll(
      d,
      (p) => _hpkeSender(
        (enc, out) =>
            _bind(
              'cipherbird_hpke_setup_s',
              (l, s) =>
                  l.lookupFunction<
                    Int32 Function(
                      Int32,
                      Int32,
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
                      Pointer<Pointer<Void>>,
                    ),
                    int Function(
                      int,
                      int,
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
                      Pointer<Pointer<Void>>,
                    )
                  >(s),
            )(
              kdf.value,
              aead.value,
              mode.value,
              p[0],
              d[0].length,
              p[1],
              d[1].length,
              p[2],
              d[2].length,
              p[3],
              d[3].length,
              p[4],
              d[4].length,
              enc,
              out,
            ),
      ),
    );
  }
}
