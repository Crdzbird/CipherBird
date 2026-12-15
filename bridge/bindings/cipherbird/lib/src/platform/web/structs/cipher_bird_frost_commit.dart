part of '../web_platform.dart';

/// Web view of the C `CryptoFrostCommit` struct.
final class CipherBirdFrostCommit extends Struct {
  const CipherBirdFrostCommit._(super._memory, super._base);

  static CipherBirdFrostCommit _new(Memory memory, int base) =>
      CipherBirdFrostCommit._(memory, base);

  /// Byte size under wasm32.
  static const int size = 32;

  CipherBirdBuffer get hidingNonce => CipherBirdBuffer._(_memory, _base + 0);
  CipherBirdBuffer get bindingNonce => CipherBirdBuffer._(_memory, _base + 8);
  CipherBirdBuffer get hidingCommit => CipherBirdBuffer._(_memory, _base + 16);
  CipherBirdBuffer get bindingCommit => CipherBirdBuffer._(_memory, _base + 24);
}
