part of '../../cipher_bird.dart';

/// The suite's file-as-key with the key media held in memory.
extension CipherBirdSuiteMedia on CipherBird {
  /// [suiteSealWithFile] with the key media as bytes: the same bytes as a
  /// file derive the same master, so either opens the other's envelope.
  Uint8List suiteSealWithMedia(
    Uint8List plaintext,
    Uint8List keyMedia, {
    Uint8List? aad,
  }) => _suiteMedia(_mediaBytes.suiteSeal, plaintext, keyMedia, aad);

  /// [suiteOpenWithFile] with the key media as bytes.
  Uint8List suiteOpenWithMedia(
    Uint8List envelope,
    Uint8List keyMedia, {
    Uint8List? aad,
  }) => _suiteMedia(_mediaBytes.suiteOpen, envelope, keyMedia, aad);

  Uint8List _suiteMedia(
    _Bytes3Dart fn,
    Uint8List data,
    Uint8List keyMedia,
    Uint8List? aad,
  ) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [data, keyMedia, a],
      (p) => _checkBufResult(
        fn(p[0], data.length, p[1], keyMedia.length, p[2], a.length),
      ),
    );
  }
}
