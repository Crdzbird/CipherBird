part of '../web_platform.dart';

/// Web view of the C `CryptoOprfBlind` struct.
final class CipherBirdOprfBlind extends Struct {
  const CipherBirdOprfBlind._(super._memory, super._base);

  static CipherBirdOprfBlind _new(Memory memory, int base) =>
      CipherBirdOprfBlind._(memory, base);

  /// Byte size under wasm32.
  static const int size = 16;

  CipherBirdBuffer get blind => CipherBirdBuffer._(_memory, _base + 0);
  CipherBirdBuffer get blindedElement => CipherBirdBuffer._(_memory, _base + 8);
}
