part of '../../cipher_bird.dart';

typedef _NoiseXX1Native =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _NoiseXX1Call =
    int Function(
      Pointer<Void>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );

typedef _NoiseXX2Native =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _NoiseXX2Call =
    int Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);

typedef _NoiseHandshakeFinishedNative = Int32 Function(Pointer<Void>);

typedef _NoiseHandshakeFinishedCall = int Function(Pointer<Void>);

typedef _NoiseHandshakeHashNative =
    Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _NoiseHandshakeHashCall =
    int Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _NoiseRemoteStaticNative =
    Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _NoiseRemoteStaticCall =
    int Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _NoiseDecryptAtNative =
    Int32 Function(
      Pointer<Void>,
      Uint64,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _NoiseDecryptAtCall =
    int Function(
      Pointer<Void>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );
