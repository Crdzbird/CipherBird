part of '../cipher_bird.dart';

/// Symmetric operations.
extension CipherBirdSymmetric on CipherBird {
  /// Generate a 32-byte random symmetric key.
  Uint8List symKeygen() => _buf(_symmetric.symKeygen);

  /// XChaCha20-Poly1305 encrypt.
  Uint8List xchacha20Encrypt(
    Uint8List plaintext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(_symmetric.xchacha20Enc, plaintext, key, aad);

  /// XChaCha20-Poly1305 decrypt.
  Uint8List xchacha20Decrypt(
    Uint8List ciphertext,
    Uint8List key, [
    Uint8List? aad,
  ]) => _symAead(_symmetric.xchacha20Dec, ciphertext, key, aad);
}

/// The one shape every AEAD call of this group shares: input, key and
/// optional associated data in, bytes out.
extension _SymmetricAead on CipherBird {
  Uint8List _symAead(
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    )
    call,
    Uint8List data,
    Uint8List key,
    Uint8List? aad,
  ) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [data, key, a],
      (p) => _buf(
        (out) => call(p[0], data.length, p[1], key.length, p[2], a.length, out),
      ),
    );
  }

  int Function(
    Pointer<Uint8>,
    int,
    Pointer<Uint8>,
    int,
    Pointer<Uint8>,
    int,
    Pointer<CipherBirdBuffer>,
  )
  _symAeadFn(String symbol) => _bind(
    symbol,
    (l, s) =>
        l.lookupFunction<
          Int32 Function(
            Pointer<Uint8>,
            Size,
            Pointer<Uint8>,
            Size,
            Pointer<Uint8>,
            Size,
            Pointer<CipherBirdBuffer>,
          ),
          int Function(
            Pointer<Uint8>,
            int,
            Pointer<Uint8>,
            int,
            Pointer<Uint8>,
            int,
            Pointer<CipherBirdBuffer>,
          )
        >(s),
  );
}
