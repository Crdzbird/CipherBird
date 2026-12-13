part of '../cipher_bird.dart';

/// The media entropy and suite entry points on bytes, looked up once.
final class _NativeMediaBytes {
  _NativeMediaBytes(DynamicLibrary lib)
    : entropy = lib.lookupFunction<_MediaEntropyBytesC, _MediaEntropyBytesDart>(
        'cipherbird_entropy_from_bytes',
      ),
      health = lib.lookupFunction<_MediaHealthBytesC, _MediaHealthBytesDart>(
        'cipherbird_entropy_assess_health_bytes',
      ),
      key = lib.lookupFunction<_MediaKeyBytesC, _MediaKeyBytesDart>(
        'cipherbird_key_from_bytes',
      ),
      seal = lib.lookupFunction<_MediaSealBytesC, _MediaSealBytesDart>(
        'cipherbird_seal_with_bytes',
      ),
      open = lib.lookupFunction<_MediaOpenBytesC, _MediaOpenBytesDart>(
        'cipherbird_open_with_bytes',
      ),
      suiteSeal = lib.lookupFunction<_Bytes3C, _Bytes3Dart>(
        'cipherbird_suite_seal_with_media',
      ),
      suiteOpen = lib.lookupFunction<_Bytes3C, _Bytes3Dart>(
        'cipherbird_suite_open_with_media',
      );

  final _MediaEntropyBytesDart entropy;
  final _MediaHealthBytesDart health;
  final _MediaKeyBytesDart key;
  final _MediaSealBytesDart seal;
  final _MediaOpenBytesDart open;
  final _Bytes3Dart suiteSeal;
  final _Bytes3Dart suiteOpen;
}
