part of '../../cipher_bird.dart';

typedef _Blake3KeyedNative =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Size,
    );

typedef _Blake3KeyedCall =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      int,
    );

typedef _Blake3DeriveKeyNative =
    CipherBirdBufferResult Function(Pointer<Utf8>, Pointer<Uint8>, Size, Size);

typedef _Blake3DeriveKeyCall =
    CipherBirdBufferResult Function(Pointer<Utf8>, Pointer<Uint8>, int, int);

typedef _Blake3Native =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size, Size);

typedef _Blake3Call = CipherBirdBufferResult Function(Pointer<Uint8>, int, int);
