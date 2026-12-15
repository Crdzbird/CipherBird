part of '../../../cipher_bird.dart';

/// HPKE (RFC 9180) methods on CipherBird.
extension CipherBirdHpkeHandles on CipherBird {
  void _hpkeFree(Pointer<Void> h) => _bind(
    'cipherbird_hpke_context_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);

  /// The sender of a setup_s call that writes the KEM encapsulation to its
  /// `CryptoBuffer* out_enc` and the context to its `CryptoHpkeContext* out`.
  HpkeSender _hpkeSender(
    int Function(Pointer<CipherBirdBuffer> enc, Pointer<Pointer<Void>> out)
    call,
  ) {
    final enc = calloc<CipherBirdBuffer>();
    try {
      final h = _handle((out) => call(enc, out));
      return HpkeSender(_copyBuf(enc.ref), HpkeContext._(this, h));
    } finally {
      calloc.free(enc);
    }
  }
}
