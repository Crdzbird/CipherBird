part of '../cipherbird_ffi.dart';

/// Throws the [CryptoException] of a nonzero [status], with the message the
/// engine left for this thread (read before any other engine call).
void _check(int status) {
  if (status != _ok) {
    throw CryptoException(
      status,
      _statusName(status).toDartString(),
      _lastError().toDartString(),
    );
  }
}

/// Runs [call] with a zeroed `CryptoBuffer* out`, checks its status and
/// returns a Dart copy of the bytes; the engine buffer is wiped and freed.
Uint8List _bytes(int Function(_Out out) call) {
  final out = calloc<CryptoBuffer>();
  try {
    _check(call(out));
    final bytes = Uint8List.fromList(out.ref.data.asTypedList(out.ref.len));
    _bufFree(out);
    return bytes;
  } finally {
    calloc.free(out);
  }
}

/// Runs [op] over native copies of [items] (an empty one is NULL).
T _withNative<T>(List<Uint8List> items, T Function(List<Pointer<Uint8>> p) op) {
  final ptrs = [
    for (final d in items)
      d.isEmpty
          ? nullptr.cast<Uint8>()
          : (calloc<Uint8>(d.length)..asTypedList(d.length).setAll(0, d)),
  ];
  try {
    return op(ptrs);
  } finally {
    for (final p in ptrs) {
      if (p != nullptr) {
        calloc.free(p);
      }
    }
  }
}
