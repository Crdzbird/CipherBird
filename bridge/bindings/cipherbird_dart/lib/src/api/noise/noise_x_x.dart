part of '../../cipher_bird.dart';

/// Noise_XX_25519_ChaChaPoly_SHA256 - mutual static-key authentication and
/// forward secrecy.
///
/// Handshake: initiator [writeMessage], responder [readMessage]+[writeMessage],
/// initiator [readMessage]+[writeMessage], responder [readMessage]; then both
/// [split]. Not thread-safe ([decryptAt] is re-entrant, see there). Call [close].
final class NoiseXX {
  NoiseXX._(this._lib, this._h);

  final CipherBird _lib;

  Pointer<Void> _h;

  Uint8List _withBuf(String sym, Uint8List a, [Uint8List? b]) {
    final pa = _lib._toNative(a);
    final pb = (b == null || b.isEmpty) ? nullptr : _lib._toNative(b);
    try {
      final fn = _lib._bind(
        sym,
        (l, s) => l.lookupFunction<_NoiseXX1Native, _NoiseXX1Call>(s),
      );
      return _lib._buf((out) => fn(_h, pa, a.length, pb, b?.length ?? 0, out));
    } finally {
      if (pa != nullptr) {
        calloc.free(pa);
      }
      if (pb != nullptr) {
        calloc.free(pb);
      }
    }
  }

  Uint8List _handshakeMsg(String sym, Uint8List? data) {
    final p = (data == null || data.isEmpty) ? nullptr : _lib._toNative(data);
    try {
      final fn = _lib._bind(
        sym,
        (l, s) => l.lookupFunction<_NoiseXX2Native, _NoiseXX2Call>(s),
      );
      return _lib._buf((out) => fn(_h, p, data?.length ?? 0, out));
    } finally {
      if (p != nullptr) {
        calloc.free(p);
      }
    }
  }

  /// Next handshake message on this side's turn, embedding an optional payload.
  Uint8List writeMessage([Uint8List? payload]) =>
      _handshakeMsg('cipherbird_noise_write_message', payload);

  /// Consume the peer's handshake message; returns its embedded payload.
  Uint8List readMessage(Uint8List message) =>
      _handshakeMsg('cipherbird_noise_read_message', message);

  /// True once all three handshake messages are processed.
  bool get handshakeFinished =>
      _lib._bind(
        'cipherbird_noise_handshake_finished',
        (l, s) =>
            l.lookupFunction<
              _NoiseHandshakeFinishedNative,
              _NoiseHandshakeFinishedCall
            >(s),
      )(_h) ==
      1;

  /// 32-byte channel-binding value both sides agree on after the handshake.
  Uint8List get handshakeHash {
    final fn = _lib._bind(
      'cipherbird_noise_handshake_hash',
      (l, s) =>
          l.lookupFunction<_NoiseHandshakeHashNative, _NoiseHandshakeHashCall>(
            s,
          ),
    );
    return _lib._buf((out) => fn(_h, out));
  }

  /// The peer's static X25519 public key learned in the handshake - pin it to
  /// stop an active MITM.
  Uint8List get remoteStatic {
    final fn = _lib._bind(
      'cipherbird_noise_remote_static',
      (l, s) =>
          l.lookupFunction<_NoiseRemoteStaticNative, _NoiseRemoteStaticCall>(s),
    );
    return _lib._buf((out) => fn(_h, out));
  }
}
