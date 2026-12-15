part of '../../cipher_bird.dart';

/// The native inputs the vault calls share: an AAD string and a packet,
/// each freed after the call.
extension _VaultMarshal on CipherBird {
  /// Runs [op] over a NUL-terminated native copy of [aad], freed afterwards.
  R _vaultWithAad<R>(String aad, R Function(Pointer<Utf8> caad) op) {
    final caad = aad.toNativeUtf8();
    try {
      return op(caad);
    } finally {
      calloc.free(caad);
    }
  }

  /// Runs [op] over a native copy of [pkt], freed afterwards.
  R _vaultWithPacket<R>(
    Packet pkt,
    R Function(Pointer<CipherBirdPacket> cpkt) op,
  ) {
    final cpkt = _packetToNative(pkt);
    try {
      return op(cpkt);
    } finally {
      _freePacketNative(cpkt);
    }
  }

  /// Runs [op] over a native copy of [bundle], every key freed afterwards.
  R _vaultWithBundle<R>(
    AsymBundleResult bundle,
    R Function(Pointer<CipherBirdAsymBundle> cb) op,
  ) {
    final cb = calloc<CipherBirdAsymBundle>();
    final keys = [
      bundle.boxPublic,
      bundle.boxSecret,
      bundle.signPublic,
      bundle.signSecret,
    ];
    final ptrs = keys.map(_toNative).toList();
    cb.ref.boxPublic.data = ptrs[0];
    cb.ref.boxPublic.len = keys[0].length;
    cb.ref.boxSecret.data = ptrs[1];
    cb.ref.boxSecret.len = keys[1].length;
    cb.ref.signPublic.data = ptrs[2];
    cb.ref.signPublic.len = keys[2].length;
    cb.ref.signSecret.data = ptrs[3];
    cb.ref.signSecret.len = keys[3].length;
    try {
      return op(cb);
    } finally {
      for (final p in ptrs) {
        if (p != nullptr) {
          calloc.free(p);
        }
      }
      calloc.free(cb);
    }
  }
}
