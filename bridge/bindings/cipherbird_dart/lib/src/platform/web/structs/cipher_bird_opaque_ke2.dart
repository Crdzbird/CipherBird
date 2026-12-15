part of '../web_platform.dart';

/// Web view of the C `CryptoOpaqueKe2` struct.
final class CipherBirdOpaqueKe2 extends Struct {
  const CipherBirdOpaqueKe2._(super._memory, super._base);

  static CipherBirdOpaqueKe2 _new(Memory memory, int base) =>
      CipherBirdOpaqueKe2._(memory, base);

  /// Byte size under wasm32.
  static const int size = 16;

  CipherBirdBuffer get ke2 => CipherBirdBuffer._(_memory, _base + 0);
  CipherBirdBuffer get serverState => CipherBirdBuffer._(_memory, _base + 8);
}
