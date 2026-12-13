part of '../cipher_bird.dart';

typedef _BlsKeygenNative = CipherBirdKeyPair Function();

typedef _BlsKeygenCall = CipherBirdKeyPair Function();

typedef _BlsSignNative =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size);

typedef _BlsSignCall =
    CipherBirdBufferResult Function(Pointer<Uint8>, int, Pointer<Uint8>, int);

typedef _BlsVerifyNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );

typedef _BlsVerifyCall =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);

typedef _BlsKeygenFromIkmNative =
    CipherBirdKeyPair Function(Pointer<Uint8>, Size);

typedef _BlsKeygenFromIkmCall = CipherBirdKeyPair Function(Pointer<Uint8>, int);
