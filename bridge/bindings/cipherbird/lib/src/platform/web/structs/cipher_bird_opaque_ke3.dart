part of '../web_platform.dart';

/// Web view of the C `CryptoOpaqueKe3` struct.
final class CipherBirdOpaqueKe3 extends Struct {
  const CipherBirdOpaqueKe3._(super._memory, super._base);

  static CipherBirdOpaqueKe3 _new(Memory memory, int base) =>
      CipherBirdOpaqueKe3._(memory, base);

  /// Byte size under wasm32.
  static const int size = 24;

  CipherBirdBuffer get ke3 => CipherBirdBuffer._(_memory, _base + 0);
  CipherBirdBuffer get sessionKey => CipherBirdBuffer._(_memory, _base + 8);
  CipherBirdBuffer get exportKey => CipherBirdBuffer._(_memory, _base + 16);
}
