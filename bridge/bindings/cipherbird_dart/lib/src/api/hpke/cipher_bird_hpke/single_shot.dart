part of '../../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpkeSingleShot on CipherBird {
  /// Single-shot base-mode encryption; returns (enc, ciphertext).
  (Uint8List, Uint8List) hpkeSealBase(
    HpkeKdf kdf,
    HpkeAead aead,
    Uint8List recipientPublic,
    Uint8List info,
    Uint8List plaintext, {
    Uint8List? aad,
  }) {
    final s = hpkeSetupS(kdf, aead, HpkeMode.base, recipientPublic, info);
    try {
      return (s.enc, s.context.seal(plaintext, aad: aad));
    } finally {
      s.context.close();
    }
  }

  /// Single-shot base-mode decryption.
  Uint8List hpkeOpenBase(
    HpkeKdf kdf,
    HpkeAead aead,
    Uint8List enc,
    Uint8List recipientSecret,
    Uint8List info,
    Uint8List ciphertext, {
    Uint8List? aad,
  }) {
    final r = hpkeSetupR(kdf, aead, HpkeMode.base, enc, recipientSecret, info);
    try {
      return r.open(ciphertext, aad: aad);
    } finally {
      r.close();
    }
  }

  Uint8List _hpkeMsg(
    String symbol,
    Pointer<Void> h,
    Uint8List data,
    Uint8List? aad,
  ) => _withNativeAll(
    [aad ?? Uint8List(0), data],
    (p) => _buf(
      (out) => _bind(
        symbol,
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(h, p[0], aad?.length ?? 0, p[1], data.length, out),
    ),
  );
}
