part of '../cipher_bird.dart';

extension _MarshalHealthReport on CipherBird {
  /// The Dart view of a calibrated health report, freeing its strings;
  /// throws when the report carries an error.
  HealthReport _healthReportOf(CipherBirdHealthReport2 r) {
    if (r.error != nullptr) {
      final message = r.error.toDartString();
      _core.strFree(r.error);
      throw Exception(message);
    }
    final summary = r.summary == nullptr ? '' : r.summary.toDartString();
    if (r.summary != nullptr) {
      _core.strFree(r.summary);
    }
    return HealthReport(
      minEntropyPerByte: r.minEntropyPerByte,
      mcvBitsPerByte: r.mcvBitsPerByte,
      markovBitsPerByte: r.markovBitsPerByte,
      floorBitsPerByte: r.floorBitsPerByte,
      sampleBytes: r.sampleBytes,
      longestRun: r.longestRun,
      rctCutoff: r.rctCutoff,
      maxWindowCount: r.maxWindowCount,
      aptCutoff: r.aptCutoff,
      aptWindow: r.aptWindow,
      rctPassed: r.rctPassed == 1,
      aptPassed: r.aptPassed == 1,
      summary: summary,
    );
  }
}
