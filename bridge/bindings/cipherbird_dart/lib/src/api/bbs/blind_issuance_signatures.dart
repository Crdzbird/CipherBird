part of '../../cipher_bird.dart';

typedef _BbsBlindCommitNative =
    Int32 Function(
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      Size,
      Pointer<CipherBirdBuffer>,
      Pointer<CipherBirdBuffer>,
    );

typedef _BbsBlindCommitCall =
    int Function(
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      int,
      Pointer<CipherBirdBuffer>,
      Pointer<CipherBirdBuffer>,
    );

typedef _BbsBlindSignNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _BbsBlindSignCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      int,
      Pointer<CipherBirdBuffer>,
    );
