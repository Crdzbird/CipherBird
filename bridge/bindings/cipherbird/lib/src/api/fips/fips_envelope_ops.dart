part of '../../cipher_bird.dart';

extension CipherBirdFipsEnvelopeOps on CipherBird {
  void _fipsEnvelopeAddPassphrase(
    Pointer<Void> h,
    Uint8List passphrase,
    int iterations,
  ) {
    final passphrasePtr = _toNative(passphrase);
    try {
      _checkResult(
        _bind(
          'cipherbird_fips_envelope_add_passphrase_slot',
          (l, s) =>
              l.lookupFunction<
                _FipsEnvelopeAddPassphraseSlotNative,
                _FipsEnvelopeAddPassphraseSlotCall
              >(s),
        )(h, passphrasePtr, passphrase.length, iterations),
      );
    } finally {
      if (passphrasePtr != nullptr) calloc.free(passphrasePtr);
    }
  }

  void _fipsEnvelopeAddKey(Pointer<Void> h, Uint8List factor) {
    final factorPtr = _toNative(factor);
    try {
      _checkResult(
        _bind(
          'cipherbird_fips_envelope_add_key_slot',
          (l, s) =>
              l.lookupFunction<
                _FipsEnvelopeAddKeySlotNative,
                _FipsEnvelopeAddKeySlotCall
              >(s),
        )(h, factorPtr, factor.length),
      );
    } finally {
      if (factorPtr != nullptr) calloc.free(factorPtr);
    }
  }

  Uint8List _fipsEnvelopeUnlockPassphrase(
    Pointer<Void> h,
    Uint8List passphrase,
  ) {
    final passphrasePtr = _toNative(passphrase);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_fips_envelope_unlock_with_passphrase',
          (l, s) =>
              l.lookupFunction<
                _FipsEnvelopeUnlockWithPassphraseNative,
                _FipsEnvelopeUnlockWithPassphraseCall
              >(s),
        )(h, passphrasePtr, passphrase.length),
      );
    } finally {
      if (passphrasePtr != nullptr) calloc.free(passphrasePtr);
    }
  }

  Uint8List _fipsEnvelopeUnlockKey(Pointer<Void> h, Uint8List factor) {
    final factorPtr = _toNative(factor);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_fips_envelope_unlock_with_key',
          (l, s) =>
              l.lookupFunction<
                _FipsEnvelopeUnlockWithKeyNative,
                _FipsEnvelopeUnlockWithKeyCall
              >(s),
        )(h, factorPtr, factor.length),
      );
    } finally {
      if (factorPtr != nullptr) calloc.free(factorPtr);
    }
  }
}
