part of '../../cipher_bird.dart';

/// X-Wing encapsulation on CipherBird.
extension CipherBirdXWingEncapsulate on CipherBird {
  /// Returns (ciphertext 1120 bytes, sharedSecret 32 bytes).
  (Uint8List, Uint8List) xwingEncapsulate(Uint8List publicKey) =>
      _withNativeBytes(
        publicKey,
        (pp, n) => _out(
          calloc<CipherBirdKemEncapsResult>(),
          (out) => _bind(
            'cipherbird_xwing_encapsulate',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdKemEncapsResult>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdKemEncapsResult>,
                  )
                >(s),
          )(pp, n, out),
          (o) => (_copyBuf(o.ref.ciphertext), _copyBuf(o.ref.sharedSecret)),
        ),
      );
}
