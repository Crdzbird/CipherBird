part of '../cipher_bird.dart';

/// The common out-parameter shapes of ABI v4 calls, each through [_out].
extension _MarshalOutputs on CipherBird {
  /// The bytes a call writes to its `CryptoBuffer* out`, copied into Dart;
  /// the engine buffer is wiped and freed. Throws for a failed status.
  Uint8List _buf(int Function(Pointer<CipherBirdBuffer> out) call) =>
      _out(calloc<CipherBirdBuffer>(), call, _takeBuf);

  /// The key pair a call writes to its `CryptoKeyPair* out`.
  KeyPairResult _keyPair(int Function(Pointer<CipherBirdKeyPair> out) call) =>
      _out(calloc<CipherBirdKeyPair>(), call, (o) => _extractKeyPair(o.ref));

  /// The opaque handle a call writes to its `H* out`.
  Pointer<Void> _handle(int Function(Pointer<Pointer<Void>> out) call) =>
      _out(calloc<Pointer<Void>>(), call, (o) => o.value);

  /// The count a call writes to its `size_t* out`.
  int _size(int Function(Pointer<Size> out) call) =>
      _out(calloc<Size>(), call, (o) => o.value);

  /// Copies the buffer at [buf] into Dart, then wipes and frees it in the
  /// engine.
  Uint8List _takeBuf(Pointer<CipherBirdBuffer> buf) {
    final ref = buf.ref;
    final out = Uint8List(ref.len);
    if (ref.data != nullptr && ref.len > 0) {
      out.setAll(0, ref.data.asTypedList(ref.len));
    }
    _core.bufferFree(buf);
    return out;
  }

  /// Releases what the struct at [ptr] owns (its buffers and strings) with
  /// the engine's free function [symbol], such as
  /// `cipherbird_file_inspection_free`. [ptr] itself stays the caller's.
  void _freeStruct(String symbol, Pointer<NativeType> ptr) => _bind(
    symbol,
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(ptr.cast<Void>());

  /// A Dart copy of the engine-owned string [s], or '' for NULL. The engine
  /// keeps ownership; free the struct that holds it afterwards.
  String _readString(Pointer<Utf8> s) => s == nullptr ? '' : s.toDartString();
}
