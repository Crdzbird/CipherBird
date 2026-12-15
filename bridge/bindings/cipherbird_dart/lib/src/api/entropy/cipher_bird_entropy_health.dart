part of '../../cipher_bird.dart';

/// Entropy-source quality assessment.
extension CipherBirdEntropyHealth on CipherBird {
  /// Assess the entropy health of [path], reading at most [maxBytes], with
  /// the local tests calibrated against [floorBitsPerByte].
  ///
  /// Run this before using a media file as a key source; a low
  /// [HealthReport.minEntropyPerByte] or a failed test means the file is a poor
  /// source regardless of how large it is. [HealthReport.summary] explains the
  /// verdict.
  HealthReport assessFileHealth(
    String path, {
    int maxBytes = 1 << 20,
    double floorBitsPerByte = 1.0,
  }) {
    final p = path.toNativeUtf8();
    try {
      final fn = _bind(
        'cipherbird_entropy_assess_file_health_v2',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Utf8>,
                Size,
                Double,
                Pointer<CipherBirdHealthReport2>,
              ),
              int Function(
                Pointer<Utf8>,
                int,
                double,
                Pointer<CipherBirdHealthReport2>,
              )
            >(s),
      );
      return _out(
        calloc<CipherBirdHealthReport2>(),
        (out) => fn(p, maxBytes, floorBitsPerByte, out),
        _healthReportOf,
      );
    } finally {
      calloc.free(p);
    }
  }
}
