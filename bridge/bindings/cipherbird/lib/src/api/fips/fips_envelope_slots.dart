part of '../../cipher_bird.dart';

extension CipherBirdFipsEnvelopeSlots on CipherBird {
  void _fipsEnvelopeRemoveSlot(Pointer<Void> h, int index) {
    _checkResult(
      _bind(
        'cipherbird_fips_envelope_remove_slot',
        (l, s) =>
            l.lookupFunction<
              CipherBirdResult Function(Pointer<Void>, Size),
              CipherBirdResult Function(Pointer<Void>, int)
            >(s),
      )(h, index),
    );
  }

  int _fipsEnvelopeSlotCount(Pointer<Void> h) {
    return _bind(
      'cipherbird_fips_envelope_slot_count',
      (l, s) =>
          l.lookupFunction<
            Size Function(Pointer<Void>),
            int Function(Pointer<Void>)
          >(s),
    )(h);
  }

  Uint8List _fipsEnvelopeSerialise(Pointer<Void> h) {
    return _checkBufResult(
      _bind(
        'cipherbird_fips_envelope_serialise',
        (l, s) =>
            l.lookupFunction<
              CipherBirdBufferResult Function(Pointer<Void>),
              CipherBirdBufferResult Function(Pointer<Void>)
            >(s),
      )(h),
    );
  }
}
