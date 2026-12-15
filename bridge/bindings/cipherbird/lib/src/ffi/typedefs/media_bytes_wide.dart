part of '../../cipher_bird.dart';

typedef _Bytes5FormatC =
    Int32 Function(
      Pointer<Uint8> oprfSecretSeed,
      Size seedLen,
      Pointer<Uint8> referenceImage,
      Size imageLen,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 coverFormat,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes5FormatDart =
    int Function(
      Pointer<Uint8> oprfSecretSeed,
      int seedLen,
      Pointer<Uint8> referenceImage,
      int imageLen,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<Uint8> cover,
      int coverLen,
      int coverFormat,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes5FormatOutC =
    Int32 Function(
      Pointer<Uint8> pkR,
      Size pkRLen,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<Uint8> info,
      Size infoLen,
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 coverFormat,
      Pointer<CipherBirdBuffer> outEnc,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes5FormatOutDart =
    int Function(
      Pointer<Uint8> pkR,
      int pkRLen,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<Uint8> info,
      int infoLen,
      Pointer<Uint8> cover,
      int coverLen,
      int coverFormat,
      Pointer<CipherBirdBuffer> outEnc,
      Pointer<CipherBirdBuffer> out,
    );
