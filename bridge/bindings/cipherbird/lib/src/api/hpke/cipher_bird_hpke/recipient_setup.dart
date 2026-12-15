part of '../../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpkeRecipientSetup on CipherBird {
  /// Receiver key schedule (any mode). Returns the established context.
  HpkeContext hpkeSetupR(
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
                'cipherbird_hpke_setup_r',
                (l, s) =>
                    l.lookupFunction<_HpkeSetupRNative, _HpkeSetupRCall>(s),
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
                p[5],
                d[5].length,
                out,
              ),
        ),
      ),
    );
  }
}
