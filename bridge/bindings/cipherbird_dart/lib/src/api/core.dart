part of '../cipher_bird.dart';

/// Core operations.
extension CipherBirdCore on CipherBird {
  /// Initialise libsodium. Call once at app start.
  void init() {
    if (_core.init() != 0) {
      throw Exception('cipherbird: init failed');
    }
  }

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
  Uint8List randomBytes(int n) => _checkBufResult(_core.randomBytes(n));

  /// Constant-time comparison. Returns true if equal.
  bool secureEqual(Uint8List a, Uint8List b) {
    final pa = _toNative(a);
    final pb = _toNative(b);
    try {
      return _core.secureEqual(pa, a.length, pb, b.length) == 1;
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
