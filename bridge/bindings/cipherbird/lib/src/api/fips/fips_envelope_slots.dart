part of '../../cipher_bird.dart';

extension CipherBirdFipsEnvelopeSlots on CipherBird {
  void _fipsEnvelopeRemoveSlot(Pointer<Void> h, int index) => _check(
    _bind(
      'cipherbird_fips_envelope_remove_slot',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Size),
            int Function(Pointer<Void>, int)
          >(s),
    )(h, index),
  );

  int _fipsEnvelopeSlotCount(Pointer<Void> h) => _bind(
    'cipherbird_fips_envelope_slot_count',
    (l, s) =>
        l.lookupFunction<
          Size Function(Pointer<Void>),
          int Function(Pointer<Void>)
        >(s),
  )(h);

  Uint8List _fipsEnvelopeSerialise(Pointer<Void> h) => _buf(
    (out) => _bind(
      'cipherbird_fips_envelope_serialise',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>),
            int Function(Pointer<Void>, Pointer<CipherBirdBuffer>)
          >(s),
    )(h, out),
  );
}
