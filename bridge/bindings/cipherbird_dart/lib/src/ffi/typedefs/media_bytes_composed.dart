part of '../../cipher_bird.dart';

typedef _Bytes3C =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );
typedef _Bytes3Dart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
    );
typedef _Bytes3FormatC =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Uint8,
    );
typedef _Bytes3FormatDart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      int,
    );
typedef _Bytes4FormatC =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Uint8,
    );
typedef _Bytes4FormatDart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      int,
    );
