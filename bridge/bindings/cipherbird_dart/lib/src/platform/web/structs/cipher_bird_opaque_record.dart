part of '../web_platform.dart';

/// Web view of the C `CryptoOpaqueRecord` struct.
final class CipherBirdOpaqueRecord extends Struct {
  const CipherBirdOpaqueRecord._(super._memory, super._base);

  static CipherBirdOpaqueRecord _new(Memory memory, int base) =>
      CipherBirdOpaqueRecord._(memory, base);

  /// Byte size under wasm32.
  static const int size = 16;

  CipherBirdBuffer get record => CipherBirdBuffer._(_memory, _base + 0);
  CipherBirdBuffer get exportKey => CipherBirdBuffer._(_memory, _base + 8);
}
