part of '../cipher_bird.dart';

/// A media file as the key - the same file always yields the same key.
///
/// Uses the DETERMINISTIC entropy path deliberately: `keyFromFile` XORs in
/// fresh system entropy and so could never reopen its own envelope.
final class KeyFileSource extends KeySource with _Builtin {
  /// Uses the file at [path] as the key material.
  const KeyFileSource(this.path);

  /// The path of the media file that is the key.
  final String path;
  @override
  int get id => 2;
  @override
  String get label => 'keyFile';
  @override
  Uint8List deriveRoot(CipherBird lib, Uint8List salt, int ops, int mem) {
    final handle = lib.entropyFromFileDeterministic(path);
    try {
      return lib.entropySymmetricKey(handle);
    } finally {
      lib.entropyFree(handle);
    }
  }
}
