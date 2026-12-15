part of '../../cipher_bird.dart';

/// A continuous entropy source fed by a live stream.
///
/// Feed camera frames, audio buffers or any bytes as they arrive with
/// [feed]; every chunk is assessed under the policy and credited only when
/// it passes, with the reason given when it does not. [generate] draws from
/// an HMAC-DRBG seeded once [LiveStatus.minCreditedBits] have been earned
/// and reseeded as more credit arrives; it throws until then. Not safe to
/// use from two isolates at once. Call [close] when done.
final class LiveEntropy {
  LiveEntropy._(this._lib, this._h);

  final CipherBird _lib;
  Pointer<Void> _h;

  /// Assess, mix and (when the policy allows) credit one chunk from logical
  /// source [sourceId]; chunks under 1024 bytes are mixed but never credited.
  LiveFeedReport feed(Uint8List chunk, {int sourceId = 0}) {
    final d = _lib._toNative(chunk);
    try {
      final fn = _lib._bind(
        'cipherbird_live_entropy_feed',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Pointer<Uint8>,
                Size,
                Uint8,
                Pointer<CipherBirdLiveFeedReport>,
              ),
              int Function(
                Pointer<Void>,
                Pointer<Uint8>,
                int,
                int,
                Pointer<CipherBirdLiveFeedReport>,
              )
            >(s),
      );
      return _lib._out(
        calloc<CipherBirdLiveFeedReport>(),
        (out) => fn(_h, d, chunk.length, sourceId, out),
        _lib._liveFeedReport,
      );
    } finally {
      if (d != nullptr) {
        calloc.free(d);
      }
    }
  }

  /// Draw [numBytes] (at most 65536). Throws until the first seed is earned.
  Uint8List generate(int numBytes) {
    final fn = _lib._bind(
      'cipherbird_live_entropy_generate',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Size, Pointer<CipherBirdBuffer>),
            int Function(Pointer<Void>, int, Pointer<CipherBirdBuffer>)
          >(s),
    );
    return _lib._buf((out) => fn(_h, numBytes, out));
  }

  /// Counters, credit and the last verdict.
  LiveStatus status() {
    final fn = _lib._bind(
      'cipherbird_live_entropy_status',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Pointer<CipherBirdLiveStatus>),
            int Function(Pointer<Void>, Pointer<CipherBirdLiveStatus>)
          >(s),
    );
    return _lib._out(
      calloc<CipherBirdLiveStatus>(),
      (out) => fn(_h, out),
      _lib._liveStatus,
    );
  }

  /// Release the native handle. Idempotent.
  void close() {
    if (_h != nullptr) {
      _lib._bind(
        'cipherbird_live_entropy_free',
        (l, s) =>
            l.lookupFunction<
              Void Function(Pointer<Void>),
              void Function(Pointer<Void>)
            >(s),
      )(_h);
      _h = nullptr;
    }
  }
}
