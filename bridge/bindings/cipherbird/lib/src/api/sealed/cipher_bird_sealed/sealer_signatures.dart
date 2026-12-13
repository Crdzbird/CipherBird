part of '../../../cipher_bird.dart';

typedef _SealedSealerBeginNative =
    Pointer<Void> Function(
      Int32,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Pointer<Utf8>>,
    );

typedef _SealedSealerBeginCall =
    Pointer<Void> Function(
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Utf8>>,
    );

typedef _SealedSealerPreambleNative =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _SealedSealerPreambleCall =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _SealedSealerPushNative =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _SealedSealerPushCall =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, int);
