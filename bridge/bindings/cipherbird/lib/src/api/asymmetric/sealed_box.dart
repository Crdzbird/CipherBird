part of '../../cipher_bird.dart';

/// Asymmetric operations.
extension CipherBirdSealedBox on CipherBird {
  /// SealedBox decrypt.
  Uint8List sealedboxDecrypt(
    Uint8List ciphertext,
    Uint8List recipientPub,
    Uint8List recipientSec,
  ) => _withNativeAll(
    [ciphertext, recipientPub, recipientSec],
    (p) => _buf(
      (out) => _asymmetric.sealedboxDecrypt(
        p[0],
        ciphertext.length,
        p[1],
        recipientPub.length,
        p[2],
        recipientSec.length,
        out,
      ),
    ),
  );

  /// SealedBox encrypt (anonymous sender).
  Uint8List sealedboxEncrypt(Uint8List plaintext, Uint8List recipientPub) =>
      _withNativeAll(
        [plaintext, recipientPub],
        (p) => _buf(
          (out) => _asymmetric.sealedboxEncrypt(
            p[0],
            plaintext.length,
            p[1],
            recipientPub.length,
            out,
          ),
        ),
      );
}
