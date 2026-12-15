part of '../cipher_bird.dart';

extension _MarshalHealthReport on CipherBird {
  /// The Dart view of the calibrated health report at [p], whose summary
  /// string is released with `cipherbird_health_report2_free`.
  HealthReport _healthReportOf(Pointer<CipherBirdHealthReport2> p) {
    final r = p.ref;
    final report = HealthReport(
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
      summary: _readString(r.summary),
    );
    _freeStruct('cipherbird_health_report2_free', p);
    return report;
  }
}
