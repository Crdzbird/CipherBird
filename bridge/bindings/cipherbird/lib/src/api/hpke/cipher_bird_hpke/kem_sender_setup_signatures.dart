part of '../../../cipher_bird.dart';

typedef _HpkeSetupSKemNative =
    Pointer<Void> Function(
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
      Pointer<Pointer<Utf8>>,
    );

typedef _HpkeSetupSKemCall =
    Pointer<Void> Function(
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
      Pointer<Pointer<Utf8>>,
    );
