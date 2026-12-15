part of '../../cipher_bird.dart';

/// Live entropy sources on CipherBird.
extension CipherBirdLiveEntropy on CipherBird {
  /// A [LiveEntropy] source under a policy: chunks below [minBitsPerByte] of
  /// min-entropy are not credited, nor, with [requireRct], chunks that fail
  /// the repetition-count test; the generator seeds after [minCreditedBits].
  LiveEntropy liveEntropy({
    double minBitsPerByte = 1.0,
    bool requireRct = true,
    double minCreditedBits = 256.0,
  }) {
    final fn = _bind(
      'cipherbird_live_entropy_new',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Double, Int32, Double, Pointer<Pointer<Void>>),
            int Function(double, int, double, Pointer<Pointer<Void>>)
          >(s),
    );
    final h = _handle(
      (out) => fn(minBitsPerByte, requireRct ? 1 : 0, minCreditedBits, out),
    );
    return LiveEntropy._(this, h);
  }

  /// The Dart view of the feed report at [p]; its reason string is
  /// released with `cipherbird_live_feed_report_free`.
  LiveFeedReport _liveFeedReport(Pointer<CipherBirdLiveFeedReport> p) {
    final r = p.ref;
    final report = LiveFeedReport(
      accepted: r.accepted == 1,
      creditedBits: r.creditedBits,
      creditedBitsTotal: r.creditedBitsTotal,
      ready: r.ready == 1,
      minEntropyPerByte: r.minEntropyPerByte,
      longestRun: r.longestRun,
      rctCutoff: r.rctCutoff,
      rctPassed: r.rctPassed == 1,
      aptPassed: r.aptPassed == 1,
      reason: _readString(r.reason),
    );
    _freeStruct('cipherbird_live_feed_report_free', p);
    return report;
  }

  /// The Dart view of the status at [p]; its last reason string is
  /// released with `cipherbird_live_status_free`.
  LiveStatus _liveStatus(Pointer<CipherBirdLiveStatus> p) {
    final s = p.ref;
    final status = LiveStatus(
      chunksFed: s.chunksFed,
      chunksAccepted: s.chunksAccepted,
      chunksRejected: s.chunksRejected,
      bytesFed: s.bytesFed,
      reseeds: s.reseeds,
      creditedBitsTotal: s.creditedBitsTotal,
      creditedBitsSinceReseed: s.creditedBitsSinceReseed,
      minCreditedBits: s.minCreditedBits,
      ready: s.ready == 1,
      lastMinEntropyPerByte: s.lastMinEntropyPerByte,
      lastLongestRun: s.lastLongestRun,
      lastRctCutoff: s.lastRctCutoff,
      lastReason: _readString(s.lastReason),
    );
    _freeStruct('cipherbird_live_status_free', p);
    return status;
  }
}
