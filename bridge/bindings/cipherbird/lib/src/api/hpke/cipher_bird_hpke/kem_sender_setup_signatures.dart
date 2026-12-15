part of '../../../cipher_bird.dart';

typedef _HpkeSetupSKemNative =
    Int32 Function(
      Int32,
      Int32,
      Int32,
      Int32,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
      Pointer<Pointer<Void>>,
    );

typedef _HpkeSetupSKemCall =
    int Function(
      int,
      int,
      int,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
      Pointer<Pointer<Void>>,
    );
