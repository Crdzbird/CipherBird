part of '../../cipher_bird.dart';

Uint8List _frostCopy(CipherBirdBuffer buf) {
  if (buf.data == nullptr || buf.len == 0) {
    return Uint8List(0);
  }
  final out = Uint8List(buf.len);
  out.setAll(0, buf.data.asTypedList(buf.len));
  return out;
}

/// The FROST, OPRF and OPAQUE structs of buffers, through their own frees.
extension _FrostOwned on CipherBird {
  /// Runs [call] on the zeroed struct [out] (allocate it with `calloc` at
  /// the call site), checks the status and returns [read] of it. [read]
  /// copies the members with [_frostCopy]; the engine free [freeSymbol]
  /// then wipes and releases every member, even when [read] throws.
  R _frostOwnedOut<T extends NativeType, R>(
    String freeSymbol,
    Pointer<T> out,
    int Function(Pointer<T> out) call,
    R Function(Pointer<T> out) read,
  ) => _out(out, call, (o) {
    try {
      return read(o);
    } finally {
      _freeStruct(freeSymbol, o);
    }
  });
}
