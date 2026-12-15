part of '../../cipher_bird.dart';

typedef _Blake2bIntoNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );
typedef _Blake2bInto =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);

/// BLAKE2b at a chosen output length on CipherBird.
extension CipherBirdBlake2bKeyed on CipherBird {
  /// BLAKE2b of [msg] computed natively at [outLen] bytes (1 to 64): the
  /// output length is a BLAKE2b parameter, so this is not a truncation of
  /// [blake2b]. [key] is absent (unkeyed) or 16 to 64 bytes; with a key the
  /// result is a MAC or key material.
  Uint8List blake2bKeyed(Uint8List msg, {Uint8List? key, int outLen = 32}) {
    final k = key ?? Uint8List(0);
    return _withNativeAll(
      [msg, k],
      (p) => _buf(
        (out) => _bind(
          'cipherbird_blake2b_keyed',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                  Size,
                  Pointer<CipherBirdBuffer>,
                ),
                int Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                  int,
                  Pointer<CipherBirdBuffer>,
                )
              >(s),
        )(p[0], msg.length, p[1], k.length, outLen, out),
      ),
    );
  }

  /// [blake2bKeyed] written into [out], whose length (1 to 64) selects the
  /// digest length; returns [out]. The engine fills the digest in one call
  /// and allocates nothing.
  Uint8List blake2bKeyedInto(Uint8List out, Uint8List msg, {Uint8List? key}) {
    final k = key ?? Uint8List(0);
    final po = calloc<Uint8>(out.isEmpty ? 1 : out.length);
    try {
      final rc = _withNativeAll(
        [msg, k],
        (p) => _bind(
          'cipherbird_blake2b_keyed_into',
          (l, s) => l.lookupFunction<_Blake2bIntoNative, _Blake2bInto>(s),
        )(po, out.length, p[0], msg.length, p[1], k.length),
      );
      _tokenCheck(rc, 'BLAKE2b');
      out.setAll(0, po.asTypedList(out.length));
      return out;
    } finally {
      calloc.free(po);
    }
  }
}
