part of '../../cipher_bird.dart';

typedef _Blake3KeyedNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _Blake3KeyedCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      int,
      Pointer<CipherBirdBuffer>,
    );

typedef _Blake3DeriveKeyNative =
    Int32 Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      Size,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _Blake3DeriveKeyCall =
    int Function(
      Pointer<Utf8>,
      Pointer<Uint8>,
      int,
      int,
      Pointer<CipherBirdBuffer>,
    );

typedef _Blake3Native =
    Int32 Function(Pointer<Uint8>, Size, Size, Pointer<CipherBirdBuffer>);

typedef _Blake3Call =
    int Function(Pointer<Uint8>, int, int, Pointer<CipherBirdBuffer>);
