part of '../cipher_bird.dart';

typedef _Keccak256Native =
    Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>);

typedef _Keccak256Call =
    int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);

typedef _Ripemd160Native =
    Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>);

typedef _Ripemd160Call =
    int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);

typedef _Secp256k1KeygenNative = Int32 Function(Pointer<CipherBirdKeyPair>);

typedef _Secp256k1KeygenCall = int Function(Pointer<CipherBirdKeyPair>);

typedef _Secp256k1PubkeyNative =
    Int32 Function(Pointer<Uint8>, Size, Int32, Pointer<CipherBirdBuffer>);

typedef _Secp256k1PubkeyCall =
    int Function(Pointer<Uint8>, int, int, Pointer<CipherBirdBuffer>);

typedef _Secp256k1SignNative =
    Int32 Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _Secp256k1SignCall =
    int Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );
