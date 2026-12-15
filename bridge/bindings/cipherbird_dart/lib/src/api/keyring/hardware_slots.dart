part of '../../cipher_bird.dart';

/// Keyring hardware slots: the raw C ABI. The `HardwareKey` library in
/// `package:cipherbird/cipherbird_hardware.dart` drives these with the
/// platform key module; use them directly only with your own module.
extension CipherBirdKeyringHardwareSlots on CipherBird {
  /// Add a hardware slot named by [keyId]; returns the fresh 32-byte factor
  /// the module must wrap. Wipe it once wrapped.
  Uint8List keyringBeginHardwareSlot(Pointer<Void> kr, Uint8List keyId) =>
      _withNativeBytes(
        keyId,
        (pid, n) => _buf(
          (out) => _bind(
            'cipherbird_keyring_add_hardware_slot',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(kr, pid, n, out),
        ),
      );

  /// Store the module-wrapped factor for the hardware slot at [index].
  bool keyringSetHardwareBlob(Pointer<Void> kr, int index, Uint8List blob) =>
      _withNativeBytes(
        blob,
        (pb, n) => _keyringDone(
          _bind(
            'cipherbird_keyring_set_hardware_blob',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(Pointer<Void>, Size, Pointer<Uint8>, Size),
                  int Function(Pointer<Void>, int, Pointer<Uint8>, int)
                >(s),
          )(kr, index, pb, n),
        ),
      );

  /// Slot type at [index]: 0 passphrase, 1 device, 2 hardware, -1 bad index.
  int keyringSlotType(Pointer<Void> kr, int index) {
    final out = calloc<Int32>();
    try {
      final status = _bind(
        'cipherbird_keyring_slot_type',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Void>, Size, Pointer<Int32>),
              int Function(Pointer<Void>, int, Pointer<Int32>)
            >(s),
      )(kr, index, out);
      if (status == CipherBirdStatus.argument) {
        return -1;
      }
      _check(status);
      return out.value;
    } finally {
      calloc.free(out);
    }
  }
}
