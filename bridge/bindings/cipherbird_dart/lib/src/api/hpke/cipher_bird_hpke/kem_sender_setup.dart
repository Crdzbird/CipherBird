part of '../../../cipher_bird.dart';

/// HPKE with a selectable KEM on CipherBird.
extension CipherBirdHpkeKemSenderSetup on CipherBird {
  /// Sender key schedule with a chosen [kem]. PQ KEMs support base and psk modes.
  HpkeSender hpkeSetupSKem(
    HpkeKem kem,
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
              'cipherbird_hpke_setup_s_kem',
              (l, s) =>
                  l.lookupFunction<_HpkeSetupSKemNative, _HpkeSetupSKemCall>(s),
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
              enc,
              out,
            ),
      ),
    );
  }
}
