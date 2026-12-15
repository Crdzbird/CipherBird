part of '../../cipher_bird.dart';

/// The caller-buffer shape every token call shares: the engine writes into a
/// buffer this side provides, which is wiped whatever the verdict, and a
/// failed status becomes a [TokenException] carrying the engine failure.
extension _TokenBuffers on CipherBird {
  /// Returns for `CIPHERBIRD_OK`; throws the [TokenException] for [status]
  /// on [format] otherwise.
  void _tokenCheck(int status, String format) {
    if (status == CipherBirdStatus.ok) {
      return;
    }
    final cause = _failure(status);
    throw TokenException(
      TokenStatus.fromStatus(status, cause.message),
      format,
      cause,
    );
  }

  /// The size a token length or capacity calculator writes to its
  /// `size_t* out`, checked like [_tokenCheck].
  int _tokenSize(String format, int Function(Pointer<Size> out) call) {
    final out = calloc<Size>();
    try {
      _tokenCheck(call(out), format);
      return out.value;
    } finally {
      calloc.free(out);
    }
  }

  /// Runs [call] with an output buffer of [cap] bytes and native copies of
  /// [inputs], and returns the bytes it reports in `*out_len`.
  Uint8List _tokenCall(
    int cap,
    String format,
    List<Uint8List> inputs,
    int Function(
      Pointer<Uint8> out,
      Pointer<Size> outLen,
      List<Pointer<Uint8>> p,
    )
    call,
  ) {
    final room = cap == 0 ? 1 : cap;
    final out = calloc<Uint8>(room);
    final outLen = calloc<Size>();
    try {
      return _withNativeAll(inputs, (p) {
        _tokenCheck(call(out, outLen, p), format);
        return Uint8List.fromList(out.asTypedList(outLen.value));
      });
    } finally {
      out.asTypedList(room).fillRange(0, room, 0);
      calloc.free(outLen);
      calloc.free(out);
    }
  }
}
