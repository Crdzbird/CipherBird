part of '../../cipher_bird.dart';

/// Asymmetric operations.
extension CipherBirdBox on CipherBird {
  /// Box encrypt: sender to recipient authenticated encryption.
  Uint8List boxEncrypt(
    Uint8List plaintext,
    Uint8List recipientPub,
    Uint8List senderSec,
  ) => _withNativeAll(
    [plaintext, recipientPub, senderSec],
    (p) => _buf(
      (out) => _asymmetric.boxEncrypt(
        p[0],
        plaintext.length,
        p[1],
        recipientPub.length,
        p[2],
        senderSec.length,
        out,
      ),
    ),
  );

  /// Box decrypt.
  Uint8List boxDecrypt(
    Uint8List ciphertext,
    Uint8List senderPub,
    Uint8List recipientSec,
  ) => _withNativeAll(
    [ciphertext, senderPub, recipientSec],
    (p) => _buf(
      (out) => _asymmetric.boxDecrypt(
        p[0],
        ciphertext.length,
        p[1],
        senderPub.length,
        p[2],
        recipientSec.length,
        out,
      ),
    ),
  );
}
