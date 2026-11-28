part of '../../cipher_bird.dart';

typedef _ZstdNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Size,
      Uint32,
      Pointer<CipherBirdBuffer>,
    );
typedef _Zstd =
    int Function(
      Pointer<Uint8>,
      int,
      int,
      int,
      Pointer<CipherBirdBuffer>,
    );

/// Bounded zstd decompression on CipherBird.
extension CipherBirdZstd on CipherBird {
  /// Decompresses [src], zstd frames (RFC 8878), into at most [maxOutput]
  /// bytes with the engine's zstd decoder. With [oneFrame], [src] must be
  /// exactly one zstd frame (no second frame, no skippable frame); with
  /// [requireContentSize], every frame must declare its size. Every header
  /// is checked before anything is decoded, so a frame that declares more
  /// than [maxOutput] costs nothing; a frame that declares no size is
  /// decoded into a buffer of at most [maxOutput] bytes, and no more than
  /// its blocks can hold (128 KiB each). A cipherpack chunk body is
  /// read with `oneFrame: true` and [maxOutput] set to the file's
  /// `chunk_size`. Throws [ZstdException] naming the refusal, and
  /// [ArgumentError] for a negative [maxOutput].
  Uint8List zstdDecompress(
    Uint8List src, {
    required int maxOutput,
    bool oneFrame = false,
    bool requireContentSize = false,
  }) {
    RangeError.checkNotNegative(maxOutput, 'maxOutput');
    final flags = (oneFrame ? 1 : 0) | (requireContentSize ? 2 : 0);
    final ps = _toNative(src);
    final out = calloc<CipherBirdBuffer>();
    try {
      final rc = _lib.lookupFunction<_ZstdNative, _Zstd>(
        'cipherbird_zstd_decompress',
      )(ps, src.length, _sizeBound(maxOutput), flags, out);
      if (rc != 0) {
        throw _zstdFailure(rc);
      }
      return _copyBuf(out.ref);
    } finally {
      if (ps != nullptr) calloc.free(ps);
      calloc.free(out);
    }
  }
}

int _sizeBound(int maxOutput) {
  const max32 = 0xFFFFFFFF;
  if (sizeOf<Size>() == 4 && maxOutput > max32) {
    return max32;
  }
  return maxOutput;
}

Exception _zstdFailure(int code) {
  final refusal = ZstdRefusal.fromCode(code);
  if (refusal == null) {
    return Exception('cipherbird: zstd decompression failed with code $code');
  }
  return ZstdException(refusal);
}
