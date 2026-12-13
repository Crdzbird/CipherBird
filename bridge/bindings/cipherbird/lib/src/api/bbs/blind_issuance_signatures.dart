part of '../../cipher_bird.dart';

typedef _BbsBlindCommitNative =
    CipherBirdBufferResult Function(
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _BbsBlindCommitCall =
    CipherBirdBufferResult Function(
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      int,
      Pointer<CipherBirdBuffer>,
    );

typedef _BbsBlindSignNative =
    CipherBirdBufferResult Function(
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
    );

typedef _BbsBlindSignCall =
    CipherBirdBufferResult Function(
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
    );
