part of '../../cipher_bird.dart';

/// Keyring hardware slots: reading a slot and unlocking with its factor.
extension CipherBirdKeyringHardwareSlotsRead on CipherBird {
  /// Key id and module-wrapped factor of the hardware slot at [index].
  (Uint8List keyId, Uint8List blob) keyringHardwareSlot(
    Pointer<Void> kr,
    int index,
  ) {
    final outId = calloc<CipherBirdBuffer>();
    final outBlob = calloc<CipherBirdBuffer>();
    try {
      final status = _bind(
        'cipherbird_keyring_hardware_slot',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Size,
                Pointer<CipherBirdBuffer>,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                int,
                Pointer<CipherBirdBuffer>,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(kr, index, outId, outBlob);
      if (status == CipherBirdStatus.argument) {
        throw StateError('cipherbird: slot $index is not a hardware slot');
      }
      _check(status);
      return (_copyBuf(outId.ref), _copyBuf(outBlob.ref));
    } finally {
      calloc.free(outId);
      calloc.free(outBlob);
    }
  }

  /// Recover the master key with the factor the module unwrapped for the
  /// hardware slot at [index].
  Uint8List keyringUnlockWithHardwareFactor(
    Pointer<Void> kr,
    int index,
    Uint8List factor,
  ) => _withNativeBytes(
    factor,
    (pf, n) => _buf(
      (out) => _bind(
        'cipherbird_keyring_unlock_with_hardware',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(kr, index, pf, n, out),
    ),
  );
}
