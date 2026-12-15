part of '../cipher_bird.dart';

typedef _BlsKeygenNative = Int32 Function(Pointer<CipherBirdKeyPair>);

typedef _BlsKeygenCall = int Function(Pointer<CipherBirdKeyPair>);

typedef _BlsSignNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _BlsSignCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );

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
    Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdKeyPair>);

typedef _BlsKeygenFromIkmCall =
    int Function(Pointer<Uint8>, int, Pointer<CipherBirdKeyPair>);
