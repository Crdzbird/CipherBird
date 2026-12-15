part of '../../cipher_bird.dart';

typedef _StreamEncCreateC =
    Int32 Function(Pointer<Uint8> key, Pointer<Pointer<Void>> out);
typedef _StreamEncCreateDart =
    int Function(Pointer<Uint8> key, Pointer<Pointer<Void>> out);
typedef _StreamEncHeaderC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _StreamEncHeaderDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _StreamEncPushC =
    Int32 Function(
      Pointer<Void> h,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Uint8 tag,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StreamEncPushDart =
    int Function(
      Pointer<Void> h,
      Pointer<Uint8> plaintext,
      int ptLen,
      int tag,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StreamEncFreeC = Void Function(Pointer<Void> h);
typedef _StreamEncFreeDart = void Function(Pointer<Void> h);
typedef _StreamDecCreateC =
    Int32 Function(
      Pointer<Uint8> key,
      Pointer<Uint8> header,
      Pointer<Pointer<Void>> out,
    );
typedef _StreamDecCreateDart =
    int Function(
      Pointer<Uint8> key,
      Pointer<Uint8> header,
      Pointer<Pointer<Void>> out,
    );
typedef _StreamDecPullC =
    Int32 Function(
      Pointer<Void> h,
      Pointer<Uint8> ciphertext,
      Size ctLen,
      Pointer<Uint8> outTag,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StreamDecPullDart =
    int Function(
      Pointer<Void> h,
      Pointer<Uint8> ciphertext,
      int ctLen,
      Pointer<Uint8> outTag,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StreamDecFreeC = Void Function(Pointer<Void> h);
typedef _StreamDecFreeDart = void Function(Pointer<Void> h);
