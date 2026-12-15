part of '../../cipher_bird.dart';

/// Entropy operations.
extension CipherBirdEntropy on CipherBird {
  /// Harvest entropy from a file (LavaRand mode).
  Pointer<Void> entropyFromFile(String path) =>
      _entropyFromPath(path, _entropy.entropyFromFile);

  /// Harvest entropy from a file (deterministic mode).
  Pointer<Void> entropyFromFileDeterministic(String path) =>
      _entropyFromPath(path, _entropy.entropyFromFileDet);

  /// Harvest entropy from multiple files (LavaRand mode).
  Pointer<Void> entropyFromFiles(List<String> paths) =>
      _entropyFromPaths(paths, _entropy.entropyFromFiles);

  /// Harvest entropy from multiple files (deterministic mode).
  Pointer<Void> entropyFromFilesDeterministic(List<String> paths) =>
      _entropyFromPaths(paths, _entropy.entropyFromFilesDet);

  Pointer<Void> _entropyFromPath(String path, _EntropyFromFileDart fn) {
    final cp = path.toNativeUtf8();
    try {
      return _handle((out) => fn(cp, out));
    } finally {
      calloc.free(cp);
    }
  }

  Pointer<Void> _entropyFromPaths(
    List<String> paths,
    _EntropyFromFilesDart fn,
  ) {
    final pathPtrs = calloc<Pointer<Utf8>>(paths.length);
    for (int i = 0; i < paths.length; i++) {
      pathPtrs[i] = paths[i].toNativeUtf8();
    }
    try {
      return _handle((out) => fn(pathPtrs, paths.length, out));
    } finally {
      for (int i = 0; i < paths.length; i++) {
        calloc.free(pathPtrs[i]);
      }
      calloc.free(pathPtrs);
    }
  }
}
