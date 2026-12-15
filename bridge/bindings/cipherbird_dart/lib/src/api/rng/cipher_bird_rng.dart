part of '../../cipher_bird.dart';

/// Stateful RNG constructors on CipherBird.
extension CipherBirdRng on CipherBird {
  /// Instantiate an HMAC-DRBG from a caller-supplied seed.
  ///
  /// [entropy] should carry at least 32 bytes of real entropy. [nonce] and
  /// [personalization] provide domain separation so two DRBGs seeded from the
  /// same entropy still produce different streams.
  Drbg drbg(Uint8List entropy, {Uint8List? nonce, Uint8List? personalization}) {
    final e = _toNative(entropy);
    final n = (nonce == null || nonce.isEmpty) ? nullptr : _toNative(nonce);
    final p = (personalization == null || personalization.isEmpty)
        ? nullptr
        : _toNative(personalization);
    try {
      final fn = _bind(
        'cipherbird_drbg_instantiate',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Pointer<Void>>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Pointer<Void>>,
              )
            >(s),
      );
      final h = _handle(
        (out) => fn(
          e,
          entropy.length,
          n,
          nonce?.length ?? 0,
          p,
          personalization?.length ?? 0,
          out,
        ),
      );
      return Drbg._(this, h);
    } finally {
      for (final ptr in [e, n, p]) {
        if (ptr != nullptr) {
          calloc.free(ptr);
        }
      }
    }
  }

  /// Create a new, unseeded Fortuna pool. Feed it via [Fortuna.addEntropy]
  /// before generating.
  Fortuna fortuna() {
    final fn = _bind(
      'cipherbird_fortuna_new',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Pointer<Void>>),
            int Function(Pointer<Pointer<Void>>)
          >(s),
    );
    return Fortuna._(this, _handle(fn));
  }
}
