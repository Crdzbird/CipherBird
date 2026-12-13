part of '../cipher_bird.dart';

extension _MediaScratchSupport on CipherBird {
  /// Runs [op] with a scratch area whose files are wiped and removed
  /// afterwards; for the path APIs that have no byte variant yet.
  R _withScratch<R>(R Function(MediaScratch s) op) {
    final s = MediaScratch();
    try {
      return op(s);
    } finally {
      s.dispose();
    }
  }
}
