part of '../cipher_bird.dart';

/// Keyring operations.
extension CipherBirdKeyring on CipherBird {
  /// New keyring with a fresh random master key.
  Pointer<Void> keyringCreate() => _handle(
    (out) => _bind(
      'cipherbird_keyring_create',
      (l, s) => l.lookupFunction<_KeyringCreateNative, _KeyringCreateCall>(s),
    )(out),
  );

  /// Wrap the master key under a >=32-byte hardware factor key.
  bool keyringAddDeviceSlot(Pointer<Void> kr, Uint8List factor) =>
      _withNativeBytes(
        factor,
        (p, n) => _keyringDone(
          _bind(
            'cipherbird_keyring_add_device_slot',
            (l, s) =>
                l.lookupFunction<
                  _KeyringAddDeviceSlotNative,
                  _KeyringAddDeviceSlotCall
                >(s),
          )(kr, p, n),
        ),
      );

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
  Uint8List keyringSerialise(Pointer<Void> kr) => _buf(
    (out) => _bind(
      'cipherbird_keyring_serialise',
      (l, s) =>
          l.lookupFunction<_KeyringSerialiseNative, _KeyringSerialiseCall>(s),
    )(kr, out),
  );

  /// Parse an envelope blob into a (locked) keyring handle (nullptr on error).
  Pointer<Void> keyringDeserialise(Uint8List blob) => _withNativeBytes(blob, (
    p,
    n,
  ) {
    final out = calloc<Pointer<Void>>();
    try {
      final status = _bind(
        'cipherbird_keyring_deserialise',
        (l, s) => l
            .lookupFunction<_KeyringDeserialiseNative, _KeyringDeserialiseCall>(
              s,
            ),
      )(p, n, out);
      return _keyringDone(status) ? out.value : nullptr;
    } finally {
      calloc.free(out);
    }
  });

  /// Recover the master key with a device factor key.
  Uint8List keyringUnlockWithDevice(Pointer<Void> kr, Uint8List factor) =>
      _withNativeBytes(
        factor,
        (p, n) => _buf(
          (out) => _bind(
            'cipherbird_keyring_unlock_with_device',
            (l, s) =>
                l.lookupFunction<
                  _KeyringUnlockWithDeviceNative,
                  _KeyringUnlockWithDeviceCall
                >(s),
          )(kr, p, n, out),
        ),
      );
}
