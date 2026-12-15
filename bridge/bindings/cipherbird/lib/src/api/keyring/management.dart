part of '../../cipher_bird.dart';

/// Keyring operations.
extension CipherBirdKeyringManagement on CipherBird {
  /// Recover the master key with a passphrase.
  Uint8List keyringUnlockWithPassphrase(Pointer<Void> kr, String passphrase) {
    final bytes = utf8.encode(passphrase);
    try {
      return keyringUnlockWithPassphraseBytes(kr, bytes);
    } finally {
      bytes.wipe();
    }
  }

  /// [keyringUnlockWithPassphrase] with the passphrase as bytes to wipe.
  Uint8List keyringUnlockWithPassphraseBytes(
    Pointer<Void> kr,
    Uint8List passphrase,
  ) {
    final cpw = _toNativeZ(passphrase);
    try {
      return _buf(
        (out) => _bind(
          'cipherbird_keyring_unlock_with_passphrase',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Void>,
                  Pointer<Utf8>,
                  Pointer<CipherBirdBuffer>,
                ),
                int Function(
                  Pointer<Void>,
                  Pointer<Utf8>,
                  Pointer<CipherBirdBuffer>,
                )
              >(s),
        )(kr, cpw, out),
      );
    } finally {
      malloc.free(cpw);
    }
  }

  /// Free a keyring handle.
  void keyringFree(Pointer<Void> kr) => _bind(
    'cipherbird_keyring_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(kr);

  /// Remove (revoke) the slot at [index]. Returns true on success, false if the
  /// index is out of range.
  bool keyringRemoveSlot(Pointer<Void> kr, int index) => _keyringDone(
    _bind(
      'cipherbird_keyring_remove_slot',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Size),
            int Function(Pointer<Void>, int)
          >(s),
    )(kr, index),
  );
}
