part of '../../cipher_bird.dart';

/// FIPS profile envelope construction on CipherBird.
extension CipherBirdFipsEnvelope on CipherBird {
  /// A fresh envelope with a module-generated master secret and no slots.
  FipsEnvelope fipsEnvelopeCreate() => FipsEnvelope._(
    this,
    _handle(
      (out) => _bind(
        'cipherbird_fips_envelope_create',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Pointer<Void>>),
              int Function(Pointer<Pointer<Void>>)
            >(s),
      )(out),
    ),
  );

  /// A stored envelope; unlock it before adding slots.
  FipsEnvelope fipsEnvelopeDeserialise(Uint8List blob) => _withNativeBytes(
    blob,
    (pb, n) => FipsEnvelope._(
      this,
      _handle(
        (out) => _bind(
          'cipherbird_fips_envelope_deserialise',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Void>>),
                int Function(Pointer<Uint8>, int, Pointer<Pointer<Void>>)
              >(s),
        )(pb, n, out),
      ),
    ),
  );

  void _fipsEnvelopeFree(Pointer<Void> h) => _bind(
    'cipherbird_fips_envelope_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
