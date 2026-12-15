part of '../../cipher_bird.dart';

typedef _BoxKeygenC = Int32 Function(Pointer<CipherBirdKeyPair> out);
typedef _BoxKeygenDart = int Function(Pointer<CipherBirdKeyPair> out);
typedef _BoxEncryptC =
    Int32 Function(
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> recipientPub,
      Size rpubLen,
      Pointer<Uint8> senderSec,
      Size ssecLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _BoxEncryptDart =
    int Function(
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> recipientPub,
      int rpubLen,
      Pointer<Uint8> senderSec,
      int ssecLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _BoxDecryptC =
    Int32 Function(
      Pointer<Uint8> ciphertext,
      Size ctLen,
      Pointer<Uint8> senderPub,
      Size spubLen,
      Pointer<Uint8> recipientSec,
      Size rsecLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _BoxDecryptDart =
    int Function(
      Pointer<Uint8> ciphertext,
      int ctLen,
      Pointer<Uint8> senderPub,
      int spubLen,
      Pointer<Uint8> recipientSec,
      int rsecLen,
      Pointer<CipherBirdBuffer> out,
    );
