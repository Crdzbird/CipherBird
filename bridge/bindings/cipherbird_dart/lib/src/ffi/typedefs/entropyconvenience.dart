part of '../../cipher_bird.dart';

typedef _KeyFromFileC =
    Int32 Function(Pointer<Utf8> path, Pointer<CipherBirdBuffer> out);
typedef _KeyFromFileDart =
    int Function(Pointer<Utf8> path, Pointer<CipherBirdBuffer> out);
typedef _SealFromFileC =
    Int32 Function(
      Pointer<Utf8> path,
      Pointer<Utf8> plaintext,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _SealFromFileDart =
    int Function(
      Pointer<Utf8> path,
      Pointer<Utf8> plaintext,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _OpenFromFileC =
    Int32 Function(
      Pointer<Utf8> path,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
typedef _OpenFromFileDart =
    int Function(
      Pointer<Utf8> path,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
