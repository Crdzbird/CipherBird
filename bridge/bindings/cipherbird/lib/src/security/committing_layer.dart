part of '../cipher_bird.dart';

/// Key-committing AEAD (UtC) layer.
final class CommittingLayer extends ProtectionLayer with _Builtin {
  /// Creates the key-committing AEAD layer.
  const CommittingLayer();
  @override
  int get id => 3;
  @override
  String get wireName => 'committing';
  @override
  Uint8List seal(CipherBird lib, Uint8List key, Uint8List aad, Uint8List pt) =>
      lib.committingEncrypt(pt, key, aad);
  @override
  Uint8List open(CipherBird lib, Uint8List key, Uint8List aad, Uint8List ct) =>
      lib.committingDecrypt(ct, key, aad);
}
