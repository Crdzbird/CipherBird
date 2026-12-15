part of '../../cipher_bird.dart';

/// Encrypting stream: preamble() once, push() each chunk, finalize() for the last
/// chunk + signed trailer; close() when done.
final class SealedStreamSealer {
  final CipherBird _cl;
  Pointer<Void> _h;
  SealedStreamSealer._(this._cl, this._h);

  /// The stream header to send first, once, before any chunk.
  Uint8List preamble() => _cl._sealedSealerPreamble(_h);

  /// Encrypts the next [chunk] (not the last).
  Uint8List push(Uint8List chunk) => _cl._sealedSealerPush(_h, chunk);

  /// Encrypts the optional [last] chunk and signs the stream; returns the
  /// final ciphertext and the signed trailer to send after it.
  (Uint8List ciphertext, Uint8List trailer) finalize([Uint8List? last]) =>
      _cl._sealedSealerFinalize(_h, last);

  /// Frees the native state and wipes its secrets; later calls fail. Safe
  /// to call more than once.
  void close() {
    if (_h != nullptr) {
      _cl._sealedSealerFree(_h);
      _h = nullptr;
    }
  }
}
