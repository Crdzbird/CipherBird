part of '../../../cipher_bird.dart';

typedef _SealedSealerBeginNative =
    Int32 Function(
      Int32,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Pointer<Void>>,
    );

typedef _SealedSealerBeginCall =
    int Function(
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Void>>,
    );

typedef _SealedSealerPreambleNative =
    Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _SealedSealerPreambleCall =
    int Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _SealedSealerPushNative =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _SealedSealerPushCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);
