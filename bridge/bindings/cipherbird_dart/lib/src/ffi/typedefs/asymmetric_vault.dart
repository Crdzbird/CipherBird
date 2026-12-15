part of '../../cipher_bird.dart';

typedef _AsymBundleGenerateC =
    Int32 Function(Pointer<CipherBirdAsymBundle> out);
typedef _AsymBundleGenerateDart =
    int Function(Pointer<CipherBirdAsymBundle> out);
typedef _AsymVaultSealC =
    Int32 Function(
      Pointer<CipherBirdAsymBundle> sender,
      Pointer<Uint8> recipientBoxPub,
      Size rpubLen,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _AsymVaultSealDart =
    int Function(
      Pointer<CipherBirdAsymBundle> sender,
      Pointer<Uint8> recipientBoxPub,
      int rpubLen,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _AsymVaultOpenC =
    Int32 Function(
      Pointer<CipherBirdPacket> packet,
      Pointer<CipherBirdAsymBundle> recipient,
      Pointer<Uint8> senderSignPub,
      Size spubLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
typedef _AsymVaultOpenDart =
    int Function(
      Pointer<CipherBirdPacket> packet,
      Pointer<CipherBirdAsymBundle> recipient,
      Pointer<Uint8> senderSignPub,
      int spubLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
