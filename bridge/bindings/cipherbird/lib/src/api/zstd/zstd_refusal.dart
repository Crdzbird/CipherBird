part of '../../cipher_bird.dart';

/// Why [CipherBirdZstd.zstdDecompress] refused its input.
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

  /// The return code of engine ABI v3, kept for compatibility (and used by
  /// the pinned vectors). ABI v4 reports a `CipherBirdStatus` code instead;
  /// see [fromStatus].
  final int code;

  /// The refusal for an ABI v3 return code, or null for any other code.
  static ZstdRefusal? fromCode(int code) {
    for (final refusal in ZstdRefusal.values) {
      if (refusal.code == code) {
        return refusal;
      }
    }
    return null;
  }

  /// The refusal for an engine ABI v4 `CipherBirdStatus` code and the
  /// engine [message], which tells the malformed-input cases apart; null for
  /// a status that is not a refusal of the input (an argument error, out of
  /// memory).
  static ZstdRefusal? fromStatus(int status, String message) =>
      switch (status) {
        CipherBirdStatus.limit => tooLarge,
        CipherBirdStatus.unavailable => dictionary,
        CipherBirdStatus.format when message.contains('follows the last') =>
          trailingData,
        CipherBirdStatus.format when message.contains('exactly one') =>
          frameCount,
        CipherBirdStatus.format when message.contains('no content size') =>
          noContentSize,
        CipherBirdStatus.format => malformed,
        _ => null,
      };
}
