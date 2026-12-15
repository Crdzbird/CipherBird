part of '../../../cipher_bird.dart';

/// Entropy operations.
extension CipherBirdEntropyOpenFromFile on CipherBird {
  /// One-liner: decrypt a packet using a file as the key.
  Uint8List openFromFile(String path, Packet pkt, String aad) {
    final cpath = path.toNativeUtf8();
    final caad = aad.toNativeUtf8();
    final cpkt = _packetToNative(pkt);
    try {
      return _buf((out) => _entropy.openFromFile(cpath, cpkt, caad, out));
    } finally {
      calloc.free(cpath);
      calloc.free(caad);
      _freePacketNative(cpkt);
    }
  }
}
