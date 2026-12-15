part of '../../cipher_bird.dart';

typedef _Bytes3C =
    Int32 Function(
      Pointer<Uint8> pt,
      Size ptLen,
      Pointer<Uint8> keyMedia,
      Size mediaLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes3Dart =
    int Function(
      Pointer<Uint8> pt,
      int ptLen,
      Pointer<Uint8> keyMedia,
      int mediaLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes3FormatC =
    Int32 Function(
      Pointer<Uint8> keyMedia,
      Size mediaLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<Uint8> stego,
      Size stegoLen,
      Uint8 stegoFormat,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes3FormatDart =
    int Function(
      Pointer<Uint8> keyMedia,
      int mediaLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<Uint8> stego,
      int stegoLen,
      int stegoFormat,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes4FormatC =
    Int32 Function(
      Pointer<Uint8> keyMedia,
      Size mediaLen,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 coverFormat,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Bytes4FormatDart =
    int Function(
      Pointer<Uint8> keyMedia,
      int mediaLen,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<Uint8> cover,
      int coverLen,
      int coverFormat,
      Pointer<CipherBirdBuffer> out,
    );
