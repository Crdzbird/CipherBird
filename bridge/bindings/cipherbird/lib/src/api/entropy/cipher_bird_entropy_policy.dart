part of '../../cipher_bird.dart';

/// Media entropy harvest with an explicit source policy on CipherBird.
extension CipherBirdEntropyPolicy on CipherBird {
  /// Harvests [path] like [entropyFromFile] (or
  /// [entropyFromFileDeterministic] when [deterministic]) under a policy:
  /// the file is refused below [minBitsPerByte] of SP 800-90B min-entropy
  /// (the plain harvests use 1.0; 0 accepts any file) and, with
  /// [requireRct], when it fails the repetition-count test. The
  /// adaptive-proportion test is reported, never required.
  Pointer<Void> entropyFromFileWithPolicy(
    String path, {
    bool deterministic = false,
    double minBitsPerByte = 1.0,
    bool requireRct = true,
  }) {
    final cp = path.toNativeUtf8();
    try {
      final fn = _bind(
        'cipherbird_entropy_from_file_with_policy',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Utf8>,
                Int32,
                Double,
                Int32,
                Pointer<Pointer<Void>>,
              ),
              int Function(
                Pointer<Utf8>,
                int,
                double,
                int,
                Pointer<Pointer<Void>>,
              )
            >(s),
      );
      return _handle(
        (out) => fn(
          cp,
          deterministic ? 1 : 0,
          minBitsPerByte,
          requireRct ? 1 : 0,
          out,
        ),
      );
    } finally {
      calloc.free(cp);
    }
  }
}
