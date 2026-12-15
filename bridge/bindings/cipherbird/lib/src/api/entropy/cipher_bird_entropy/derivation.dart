part of '../../../cipher_bird.dart';

/// Entropy operations.
extension CipherBirdEntropyDerivation on CipherBird {
  /// Derive all 6 domain-separated keys at once.
  DerivedKeysResult entropyDeriveAll(Pointer<Void> handle) => _out(
    calloc<CipherBirdDerivedKeys>(),
    (out) => _entropy.entropyDeriveAll(handle, out),
    (o) => DerivedKeysResult(
      symmetricKey: _copyBuf(o.ref.symmetricKey),
      vaultMasterKey: _copyBuf(o.ref.vaultMasterKey),
      signingSeed: _copyBuf(o.ref.signingSeed),
      boxSeed: _copyBuf(o.ref.boxSeed),
      streamKey: _copyBuf(o.ref.streamKey),
      rawEntropy: _copyBuf(o.ref.rawEntropy),
    ),
  );

  /// Derive a 32-byte symmetric key from an entropy handle.
  Uint8List entropySymmetricKey(Pointer<Void> handle) =>
      _buf((out) => _entropy.entropySymKey(handle, out));

  /// Get the 64-byte raw mixed entropy.
  Uint8List entropyRaw(Pointer<Void> handle) =>
      _buf((out) => _entropy.entropyRaw(handle, out));

  /// Get the 32-byte entropy boost key.
  Uint8List entropyBoost(Pointer<Void> handle) =>
      _buf((out) => _entropy.entropyBoost(handle, out));

  /// Get entropy info.
  EntropyInfoResult entropyInfo(Pointer<Void> handle) => _out(
    calloc<CipherBirdEntropyInfo>(),
    (out) => _entropy.entropyInfo(handle, out),
    (o) {
      final result = EntropyInfoResult(
        path: _readString(o.ref.path),
        fileSize: o.ref.fileSize,
        chunksRead: o.ref.chunksRead,
        entropyBits: o.ref.entropyBits,
      );
      _freeStruct('cipherbird_entropy_info_free', o);
      return result;
    },
  );

  /// Get a full asymmetric bundle from entropy.
  AsymBundleResult entropyAsymBundle(Pointer<Void> handle) => _out(
    calloc<CipherBirdAsymBundle>(),
    (out) => _entropy.entropyAsymBundle(handle, out),
    (o) => _extractBundle(o.ref),
  );

  /// Refresh system entropy in-place.
  void entropyRefresh(Pointer<Void> handle) =>
      _check(_entropy.entropyRefresh(handle));

  /// Free an entropy handle.
  void entropyFree(Pointer<Void> handle) => _entropy.entropyFree(handle);

  /// One-liner: get a 32-byte key from any file.
  Uint8List keyFromFile(String path) {
    final cp = path.toNativeUtf8();
    try {
      return _buf((out) => _entropy.keyFromFile(cp, out));
    } finally {
      calloc.free(cp);
    }
  }

  /// One-liner: encrypt plaintext using a file as the key.
  Packet sealFromFile(String path, String plaintext, String aad) {
    final cpath = path.toNativeUtf8();
    final cpt = plaintext.toNativeUtf8();
    final caad = aad.toNativeUtf8();
    try {
      return _packet((out) => _entropy.sealFromFile(cpath, cpt, caad, out));
    } finally {
      calloc.free(cpath);
      calloc.free(cpt);
      calloc.free(caad);
    }
  }
}
