part of '../../cipher_bird.dart';

/// Decrypting stream: pull() each chunk (isFinal on the last), then finalize()
/// to verify the sender signature over the whole stream.
final class SealedStreamOpener {
  final CipherBird _cl;
  Pointer<Void> _h;
  SealedStreamOpener._(this._cl, this._h);

  /// Decrypts the next chunk [ct]; `isFinal` is true for the last one.
  /// Throws [CipherBirdException] for a tampered or reordered chunk.
  (Uint8List plaintext, bool isFinal) pull(Uint8List ct) =>
      _cl._sealedOpenerPull(_h, ct);

  /// Verifies the sender's signature in [trailer] over the whole stream;
  /// throws [CipherBirdException] when it does not hold.
  void finalize(Uint8List trailer) => _cl._sealedOpenerFinalize(_h, trailer);

  /// Frees the native state and wipes its secrets; later calls fail. Safe
  /// to call more than once.
  void close() {
    if (_h != nullptr) {
      _cl._sealedOpenerFree(_h);
      _h = nullptr;
    }
  }
}
