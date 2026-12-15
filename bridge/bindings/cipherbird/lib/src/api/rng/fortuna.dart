part of '../../cipher_bird.dart';

/// Fortuna-style entropy pool.
///
/// Accumulates entropy events from independent logical sources and reseeds
/// itself once enough has arrived - so it recovers ("heals") after a state
/// compromise, provided at least one source stays unpredictable. Feed it with
/// [addEntropy]; [generate] throws until the pool has seeded at least once.
final class Fortuna {
  Fortuna._(this._lib, this._h);

  final CipherBird _lib;
  Pointer<Void> _h;

  /// Add an entropy event from logical source [sourceId] (0..255). Distinct
  /// sources must use distinct ids - that separation is what the healing
  /// guarantee rests on.
  void addEntropy(int sourceId, Uint8List data) {
    final d = _lib._toNative(data);
    try {
      _lib._check(
        _lib._bind(
          'cipherbird_fortuna_add_entropy',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Void>, Uint8, Pointer<Uint8>, Size),
                int Function(Pointer<Void>, int, Pointer<Uint8>, int)
              >(s),
        )(_h, sourceId, d, data.length),
      );
    } finally {
      if (d != nullptr) {
        calloc.free(d);
      }
    }
  }

  /// Generate [numBytes]. Throws if the pool has never reseeded.
  Uint8List generate(int numBytes) {
    final fn = _lib._bind(
      'cipherbird_fortuna_generate',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Size, Pointer<CipherBirdBuffer>),
            int Function(Pointer<Void>, int, Pointer<CipherBirdBuffer>)
          >(s),
    );
    return _lib._buf((out) => fn(_h, numBytes, out));
  }

  /// Force a reseed now, without waiting for the accumulation threshold.
  void reseed() => _lib._check(
    _lib._bind(
      'cipherbird_fortuna_reseed',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>),
            int Function(Pointer<Void>)
          >(s),
    )(_h),
  );

  /// How many times the pool has reseeded. `0` means never seeded, so
  /// [generate] would throw.
  int reseedCount() => _lib._bind(
    'cipherbird_fortuna_reseed_count',
    (l, s) =>
        l.lookupFunction<
          Uint64 Function(Pointer<Void>),
          int Function(Pointer<Void>)
        >(s),
  )(_h);

  /// Release the native handle. Idempotent; safe to call more than once.
  void close() {
    if (_h != nullptr) {
      _lib._bind(
        'cipherbird_fortuna_free',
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
