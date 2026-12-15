part of '../../cipher_bird.dart';

typedef _Blake2bC =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Blake2bDart =
    int Function(
      Pointer<Uint8> msg,
      int msgLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Sha256C =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Sha256Dart =
    int Function(Pointer<Uint8> msg, int msgLen, Pointer<CipherBirdBuffer> out);
typedef _Sha512C =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Sha512Dart =
    int Function(Pointer<Uint8> msg, int msgLen, Pointer<CipherBirdBuffer> out);
typedef _HmacSha512C =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _HmacSha512Dart =
    int Function(
      Pointer<Uint8> msg,
      int msgLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _HmacSha512VerifyC =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<Uint8> mac,
      Size macLen,
      Pointer<Uint8> key,
      Size keyLen,
    );
typedef _HmacSha512VerifyDart =
    int Function(
      Pointer<Uint8> msg,
      int msgLen,
      Pointer<Uint8> mac,
      int macLen,
      Pointer<Uint8> key,
      int keyLen,
    );
