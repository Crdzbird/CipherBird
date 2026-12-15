part of '../../cipher_bird.dart';

extension CipherBirdFipsEnvelopeOps on CipherBird {
  void _fipsEnvelopeAddPassphrase(
    Pointer<Void> h,
    Uint8List passphrase,
    int iterations,
  ) => _withNativeBytes(
    passphrase,
    (p, n) => _check(
      _bind(
        'cipherbird_fips_envelope_add_passphrase_slot',
        (l, s) =>
            l.lookupFunction<
              _FipsEnvelopeAddPassphraseSlotNative,
              _FipsEnvelopeAddPassphraseSlotCall
            >(s),
      )(h, p, n, iterations),
    ),
  );

  void _fipsEnvelopeAddKey(Pointer<Void> h, Uint8List factor) =>
      _withNativeBytes(
        factor,
        (p, n) => _check(
          _bind(
            'cipherbird_fips_envelope_add_key_slot',
            (l, s) =>
                l.lookupFunction<
                  _FipsEnvelopeAddKeySlotNative,
                  _FipsEnvelopeAddKeySlotCall
                >(s),
          )(h, p, n),
        ),
      );

  Uint8List _fipsEnvelopeUnlockPassphrase(
    Pointer<Void> h,
    Uint8List passphrase,
  ) => _fipsEnvelopeUnlock(
    'cipherbird_fips_envelope_unlock_with_passphrase',
    h,
    passphrase,
  );

  Uint8List _fipsEnvelopeUnlockKey(Pointer<Void> h, Uint8List factor) =>
      _fipsEnvelopeUnlock(
        'cipherbird_fips_envelope_unlock_with_key',
        h,
        factor,
      );

  Uint8List _fipsEnvelopeUnlock(
    String symbol,
    Pointer<Void> h,
    Uint8List secret,
  ) => _withNativeBytes(
    secret,
    (p, n) => _buf(
      (out) => _bind(
        symbol,
        (l, s) => l
            .lookupFunction<_FipsEnvelopeUnlockNative, _FipsEnvelopeUnlockCall>(
              s,
            ),
      )(h, p, n, out),
    ),
  );
}
