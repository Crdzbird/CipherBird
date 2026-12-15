part of '../../../cipher_bird.dart';

/// The HPKE receiver key schedule for any of the supported KEMs.
extension CipherBirdHpkeKemRecipientSetup on CipherBird {
  /// Receiver key schedule with a chosen [kem].
  HpkeContext hpkeSetupRKem(
    HpkeKem kem,
    HpkeKdf kdf,
    HpkeAead aead,
    HpkeMode mode,
    Uint8List enc,
    Uint8List recipientSecret,
    Uint8List info, {
    Uint8List? psk,
    Uint8List? pskId,
    Uint8List? senderPublic,
  }) {
    final d = [
      enc,
      recipientSecret,
      info,
      psk ?? Uint8List(0),
      pskId ?? Uint8List(0),
      senderPublic ?? Uint8List(0),
    ];
    return _withNativeAll(
      d,
      (p) => HpkeContext._(
        this,
        _handle(
          (out) =>
              _bind(
                'cipherbird_hpke_setup_r_kem',
                (l, s) =>
                    l.lookupFunction<_HpkeSetupRKemNative, _HpkeSetupRKemCall>(
                      s,
                    ),
              )(
                kem.value,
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
                p[5],
                d[5].length,
                out,
              ),
        ),
      ),
    );
  }
}
