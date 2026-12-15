part of '../../cipher_bird.dart';

/// Incremental BLAKE3 and Noise XX constructors on CipherBird.
extension CipherBirdNoise on CipherBird {
  /// Incremental BLAKE3; pass a 32-byte [key] for keyed (MAC) mode.
  Blake3Hasher blake3Hasher({Uint8List? key}) {
    if (key != null && key.length != 32) {
      throw ArgumentError('cipherbird: BLAKE3 key must be exactly 32 bytes');
    }
    final p = (key == null) ? nullptr : _toNative(key);
    try {
      final fn = _bind(
        'cipherbird_blake3_hasher_create',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Void>>),
              int Function(Pointer<Uint8>, int, Pointer<Pointer<Void>>)
            >(s),
      );
      return Blake3Hasher._(
        this,
        _handle((out) => fn(p, key?.length ?? 0, out)),
      );
    } finally {
      if (p != nullptr) {
        calloc.free(p);
      }
    }
  }

  /// Create a Noise XX state from this side's X25519 keypair (see
  /// `x25519Keygen`). Both sides must use the same [prologue].
  NoiseXX noise({
    required bool initiator,
    required Uint8List staticPublic,
    required Uint8List staticSecret,
    Uint8List? prologue,
  }) {
    if (staticPublic.length != 32 || staticSecret.length != 32) {
      throw ArgumentError(
        'cipherbird: Noise static keys must be 32 bytes each',
      );
    }
    final pp = _toNative(staticPublic), ps = _toNative(staticSecret);
    final pr = (prologue == null || prologue.isEmpty)
        ? nullptr
        : _toNative(prologue);
    try {
      final fn = _bind('cipherbird_noise_create', _noiseCreateFn);
      final h = _handle(
        (out) => fn(
          initiator ? 1 : 0,
          pp,
          32,
          ps,
          32,
          pr,
          prologue?.length ?? 0,
          out,
        ),
      );
      return NoiseXX._(this, h);
    } finally {
      calloc.free(pp);
      calloc.free(ps);
      if (pr != nullptr) {
        calloc.free(pr);
      }
    }
  }
}

typedef _NoiseCreateCall =
    int Function(
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Void>>,
    );

_NoiseCreateCall _noiseCreateFn(DynamicLibrary l, String s) =>
    l.lookupFunction<
      Int32 Function(
        Int32,
        Pointer<Uint8>,
        Size,
        Pointer<Uint8>,
        Size,
        Pointer<Uint8>,
        Size,
        Pointer<Pointer<Void>>,
      ),
      _NoiseCreateCall
    >(s);
