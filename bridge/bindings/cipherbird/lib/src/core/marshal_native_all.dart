part of '../cipher_bird.dart';

extension _MarshalNativeAll on CipherBird {
  /// Runs [op] over native copies of every buffer in [data], freed
  /// afterwards. An empty buffer is passed as a NULL pointer.
  R _withNativeAll<R>(
    List<Uint8List> data,
    R Function(List<Pointer<Uint8>> ptrs) op,
  ) {
    final ptrs = <Pointer<Uint8>>[];
    try {
      for (final d in data) {
        ptrs.add(_toNative(d));
      }
      return op(ptrs);
    } finally {
      for (final p in ptrs) {
        if (p != nullptr) {
          calloc.free(p);
        }
      }
    }
  }
}
