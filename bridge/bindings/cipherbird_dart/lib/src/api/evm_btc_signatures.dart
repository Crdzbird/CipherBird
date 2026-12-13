part of '../cipher_bird.dart';

typedef _Keccak256Native =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size);

typedef _Keccak256Call = CipherBirdBufferResult Function(Pointer<Uint8>, int);

typedef _Ripemd160Native =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size);

typedef _Ripemd160Call = CipherBirdBufferResult Function(Pointer<Uint8>, int);

typedef _Secp256k1KeygenNative = CipherBirdKeyPair Function();

typedef _Secp256k1KeygenCall = CipherBirdKeyPair Function();

typedef _Secp256k1PubkeyNative =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size, Int32);

typedef _Secp256k1PubkeyCall =
    CipherBirdBufferResult Function(Pointer<Uint8>, int, int);

typedef _Secp256k1SignNative =
    CipherBirdBufferResult Function(Pointer<Uint8>, Pointer<Uint8>, Size);

typedef _Secp256k1SignCall =
    CipherBirdBufferResult Function(Pointer<Uint8>, Pointer<Uint8>, int);
