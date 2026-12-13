part of '../cipher_bird.dart';

/// Keyring operations.
extension CipherBirdKeyring on CipherBird {
  /// New keyring with a fresh random master key.
  Pointer<Void> keyringCreate() => _bind(
    'cipherbird_keyring_create',
    (l, s) => l.lookupFunction<_KeyringCreateNative, _KeyringCreateCall>(s),
  )();

  /// Wrap the master key under a >=32-byte hardware factor key.
  bool keyringAddDeviceSlot(Pointer<Void> kr, Uint8List factor) {
    final p = malloc<Uint8>(factor.length);
    p.asTypedList(factor.length).setAll(0, factor);
    try {
      return _bind(
            'cipherbird_keyring_add_device_slot',
            (l, s) =>
                l.lookupFunction<
                  _KeyringAddDeviceSlotNative,
                  _KeyringAddDeviceSlotCall
                >(s),
          )(kr, p, factor.length) ==
          1;
    } finally {
      malloc.free(p);
    }
  }

  /// Wrap the master key under an Argon2id passphrase.
  bool keyringAddPassphraseSlot(
    Pointer<Void> kr,
    String passphrase,
    KdfPreset kdf,
  ) {
    final bytes = utf8.encode(passphrase);
    try {
      return keyringAddPassphraseSlotBytes(kr, bytes, kdf);
    } finally {
      bytes.wipe();
    }
  }

  /// Number of slots.
  int keyringSlotCount(Pointer<Void> kr) => _bind(
    'cipherbird_keyring_slot_count',
    (l, s) =>
        l.lookupFunction<_KeyringSlotCountNative, _KeyringSlotCountCall>(s),
  )(kr);

  /// Serialise the envelope blob (no plaintext key).
  Uint8List keyringSerialise(Pointer<Void> kr) => _checkBufResult(
    _bind(
      'cipherbird_keyring_serialise',
      (l, s) =>
          l.lookupFunction<_KeyringSerialiseNative, _KeyringSerialiseCall>(s),
    )(kr),
  );

  /// Parse an envelope blob into a (locked) keyring handle (nullptr on error).
  Pointer<Void> keyringDeserialise(Uint8List blob) {
    final p = malloc<Uint8>(blob.length);
    p.asTypedList(blob.length).setAll(0, blob);
    final errPtr = malloc<Pointer<Utf8>>()..value = nullptr;
    try {
      return _bind(
        'cipherbird_keyring_deserialise',
        (l, s) => l
            .lookupFunction<_KeyringDeserialiseNative, _KeyringDeserialiseCall>(
              s,
            ),
      )(p, blob.length, errPtr);
    } finally {
      malloc.free(p);
      malloc.free(errPtr);
    }
  }

  /// Recover the master key with a device factor key.
  Uint8List keyringUnlockWithDevice(Pointer<Void> kr, Uint8List factor) {
    final p = malloc<Uint8>(factor.length);
    p.asTypedList(factor.length).setAll(0, factor);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_keyring_unlock_with_device',
          (l, s) =>
              l.lookupFunction<
                _KeyringUnlockWithDeviceNative,
                _KeyringUnlockWithDeviceCall
              >(s),
        )(kr, p, factor.length),
      );
    } finally {
      malloc.free(p);
    }
  }
}
