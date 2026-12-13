part of '../../cipher_bird.dart';

typedef _NoiseXX1Native =
    CipherBirdBufferResult Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );

typedef _NoiseXX1Call =
    CipherBirdBufferResult Function(
      Pointer<Void>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
    );

typedef _NoiseXX2Native =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _NoiseXX2Call =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _NoiseHandshakeFinishedNative = Int32 Function(Pointer<Void>);

typedef _NoiseHandshakeFinishedCall = int Function(Pointer<Void>);

typedef _NoiseHandshakeHashNative =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _NoiseHandshakeHashCall =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _NoiseRemoteStaticNative =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _NoiseRemoteStaticCall = CipherBirdBufferResult Function(Pointer<Void>);
