part of '../../cipher_bird.dart';

typedef _SealedBoxEncryptC =
    Int32 Function(
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> recipientPub,
      Size rpubLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _SealedBoxEncryptDart =
    int Function(
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> recipientPub,
      int rpubLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _SealedBoxDecryptC =
    Int32 Function(
      Pointer<Uint8> ciphertext,
      Size ctLen,
      Pointer<Uint8> recipientPub,
      Size rpubLen,
      Pointer<Uint8> recipientSec,
      Size rsecLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _SealedBoxDecryptDart =
    int Function(
      Pointer<Uint8> ciphertext,
      int ctLen,
      Pointer<Uint8> recipientPub,
      int rpubLen,
      Pointer<Uint8> recipientSec,
      int rsecLen,
      Pointer<CipherBirdBuffer> out,
    );
