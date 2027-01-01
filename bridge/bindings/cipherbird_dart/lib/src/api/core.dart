part of '../cipher_bird.dart';

/// Core operations.
extension CipherBirdCore on CipherBird {
  /// Initialise libsodium. Call once at app start.
  void init() => _check(_core.init());

  /// Get the library version string.
  String version() => _core.version().toDartString();

  /// The engine's C ABI version: the major version in the high 16 bits and
  /// the minor version in the low 16 bits.
  int abiVersion() => _bind(
    'cipherbird_abi_version',
    (l, s) => l.lookupFunction<Uint32 Function(), int Function()>(s),
  )();

  /// The families this engine was built with.
  Set<EngineFeature> features() {
    final bits = _bind(
      'cipherbird_features',
      (l, s) => l.lookupFunction<Uint32 Function(), int Function()>(s),
    )();
    return {
      for (final f in EngineFeature.values)
        if (bits & f.bit != 0) f,
    };
  }

  /// Generate n cryptographically secure random bytes.
  Uint8List randomBytes(int n) => _buf((out) => _core.randomBytes(n, out));

  /// Whether this platform can measure physical noise for [trueRandomBytes].
  /// False on the web, where browsers blur their timers.
  bool get trueRandomAvailable => _core.trueRandomAvailable() == 1;

  /// Generate n bytes (1 to 65536) from physical noise measured during the
  /// call: processor timing, health-tested, extracted and mixed with the
  /// system generator, so never weaker than [randomBytes]. It takes about
  /// 2 ms plus 1 ms per 32 bytes: use it for keys and seeds. Throws a
  /// [CipherBirdException] where the platform cannot measure noise or the
  /// noise fails its tests.
  Uint8List trueRandomBytes(int n) =>
      _buf((out) => _core.trueRandomBytes(n, out));

  /// Constant-time comparison. Returns true if equal.
  bool secureEqual(Uint8List a, Uint8List b) {
    final pa = _toNative(a);
    final pb = _toNative(b);
    try {
      return _verified(_core.secureEqual(pa, a.length, pb, b.length));
    } finally {
      if (pa != nullptr) {
        calloc.free(pa);
      }
      if (pb != nullptr) {
        calloc.free(pb);
      }
    }
  }
}
