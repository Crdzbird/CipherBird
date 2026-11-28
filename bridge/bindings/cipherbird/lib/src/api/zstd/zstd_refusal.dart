part of '../../cipher_bird.dart';

/// Why [CipherBirdZstd.zstdDecompress] refused its input: one value per
/// engine return code.
enum ZstdRefusal {
  /// Empty, not zstd, or a frame that is truncated, corrupt, or fails its
  /// checksum or declared size.
  malformed(-2),

  /// The output would exceed the maximum, by the sizes the frames declare or
  /// while decoding a frame that declares none.
  tooLarge(-3),

  /// The content size was required and a frame does not declare it.
  noContentSize(-4),

  /// Bytes follow the last frame that do not start another frame.
  trailingData(-5),

  /// One frame was asked for and a second frame or a skippable frame came.
  frameCount(-6),

  /// A frame needs a dictionary; none is supported.
  dictionary(-7);

  const ZstdRefusal(this.code);

  /// The C ABI return code.
  final int code;

  /// The refusal for an engine return code, or null for any other code.
  static ZstdRefusal? fromCode(int code) {
    for (final refusal in ZstdRefusal.values) {
      if (refusal.code == code) {
        return refusal;
      }
    }
    return null;
  }
}
