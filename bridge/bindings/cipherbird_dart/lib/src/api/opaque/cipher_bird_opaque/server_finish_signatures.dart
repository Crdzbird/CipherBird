part of '../../../cipher_bird.dart';

typedef _OpaqueServerFinishNative =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size);

typedef _OpaqueServerFinishCall =
    CipherBirdBufferResult Function(Pointer<Uint8>, int, Pointer<Uint8>, int);

typedef _OpaqueRecordFreeNative =
    Void Function(Pointer<CipherBirdOpaqueRecord>);

typedef _OpaqueRecordFreeCall = void Function(Pointer<CipherBirdOpaqueRecord>);

typedef _OpaqueKe1FreeNative = Void Function(Pointer<CipherBirdOpaqueKe1>);

typedef _OpaqueKe1FreeCall = void Function(Pointer<CipherBirdOpaqueKe1>);

typedef _OpaqueKe2FreeNative = Void Function(Pointer<CipherBirdOpaqueKe2>);

typedef _OpaqueKe2FreeCall = void Function(Pointer<CipherBirdOpaqueKe2>);

typedef _OpaqueKe3FreeNative = Void Function(Pointer<CipherBirdOpaqueKe3>);

typedef _OpaqueKe3FreeCall = void Function(Pointer<CipherBirdOpaqueKe3>);
