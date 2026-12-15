part of '../cipher_bird.dart';

extension _MarshalStructs on CipherBird {
  /// The packet a call writes to its `CryptoPacket* out`.
  Packet _packet(int Function(Pointer<CipherBirdPacket> out) call) => _out(
    calloc<CipherBirdPacket>(),
    call,
    (o) => Packet(
      ciphertext: _copyBuf(o.ref.ciphertext),
      signature: _copyBuf(o.ref.signature),
      kdfSalt: _copyBuf(o.ref.kdfSalt),
    ),
  );

  Pointer<CipherBirdPacket> _packetToNative(Packet pkt) {
    final cpkt = calloc<CipherBirdPacket>();
    final ct = _toNative(pkt.ciphertext);
    final sig = _toNative(pkt.signature);
    final salt = _toNative(pkt.kdfSalt);
    cpkt.ref.ciphertext.data = ct;
    cpkt.ref.ciphertext.len = pkt.ciphertext.length;
    cpkt.ref.signature.data = sig;
    cpkt.ref.signature.len = pkt.signature.length;
    cpkt.ref.kdfSalt.data = salt;
    cpkt.ref.kdfSalt.len = pkt.kdfSalt.length;
    return cpkt;
  }

  void _freePacketNative(Pointer<CipherBirdPacket> cpkt) {
    if (cpkt.ref.ciphertext.data != nullptr) {
      calloc.free(cpkt.ref.ciphertext.data);
    }
    if (cpkt.ref.signature.data != nullptr) {
      calloc.free(cpkt.ref.signature.data);
    }
    if (cpkt.ref.kdfSalt.data != nullptr) {
      calloc.free(cpkt.ref.kdfSalt.data);
    }
    calloc.free(cpkt);
  }

  KeyPairResult _extractKeyPair(CipherBirdKeyPair kp) {
    return KeyPairResult(
      publicKey: _copyBuf(kp.publicKey),
      secretKey: _copyBuf(kp.secretKey),
    );
  }

  KeyPairResult _requireKeyPair(KeyPairResult kp, String what) {
    if (kp.publicKey.isEmpty || kp.secretKey.isEmpty) {
      throw StateError('$what key derivation is not available in this engine');
    }
    return kp;
  }

  AsymBundleResult _extractBundle(CipherBirdAsymBundle ab) {
    return AsymBundleResult(
      boxPublic: _copyBuf(ab.boxPublic),
      boxSecret: _copyBuf(ab.boxSecret),
      signPublic: _copyBuf(ab.signPublic),
      signSecret: _copyBuf(ab.signSecret),
    );
  }
}
