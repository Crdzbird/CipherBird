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
    int Function(Pointer<Uint8>, int, int, int, Pointer<CipherBirdBuffer>);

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
  /// `chunk_size`. Throws [ZstdException] naming the refusal,
  /// [CipherBirdException] for an engine failure that is not a refusal of
  /// the input (out of memory), and [ArgumentError] for a negative
  /// [maxOutput].
  Uint8List zstdDecompress(
    Uint8List src, {
    required int maxOutput,
    bool oneFrame = false,
    bool requireContentSize = false,
  }) {
    RangeError.checkNotNegative(maxOutput, 'maxOutput');
    final flags = (oneFrame ? 1 : 0) | (requireContentSize ? 2 : 0);
    try {
      return _withNativeBytes(
        src,
        (ps, n) => _buf(
          (out) => _bind(
            'cipherbird_zstd_decompress',
            (l, s) => l.lookupFunction<_ZstdNative, _Zstd>(s),
          )(ps, n, _sizeBound(maxOutput), flags, out),
        ),
      );
    } on CipherBirdException catch (e) {
      final refusal = ZstdRefusal.fromStatus(e.status, e.message);
      if (refusal == null) {
        rethrow;
      }
      throw ZstdException(refusal, e);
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
