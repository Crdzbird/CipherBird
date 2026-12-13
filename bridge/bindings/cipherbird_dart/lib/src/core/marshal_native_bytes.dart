part of '../cipher_bird.dart';

extension _MarshalNativeBytes on CipherBird {
  /// Runs [op] over a native copy of [data], which is wiped and freed
  /// afterwards. An empty [data] is passed as a NULL pointer of length 0.
  R _withNativeBytes<R>(
    Uint8List data,
    R Function(Pointer<Uint8> ptr, int len) op,
  ) {
    final ptr = _toNative(data);
    try {
      return op(ptr, data.length);
    } finally {
      if (ptr != nullptr) {
        calloc.free(ptr);
      }
    }
  }
}
