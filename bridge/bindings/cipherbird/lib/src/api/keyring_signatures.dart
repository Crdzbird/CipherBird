part of '../cipher_bird.dart';

typedef _KeyringCreateNative = Pointer<Void> Function();

typedef _KeyringCreateCall = Pointer<Void> Function();

typedef _KeyringAddDeviceSlotNative =
    Int32 Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _KeyringAddDeviceSlotCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _KeyringSlotCountNative = Size Function(Pointer<Void>);

typedef _KeyringSlotCountCall = int Function(Pointer<Void>);

typedef _KeyringSerialiseNative =
    CipherBirdBufferResult Function(Pointer<Void>);

typedef _KeyringSerialiseCall = CipherBirdBufferResult Function(Pointer<Void>);

typedef _KeyringDeserialiseNative =
    Pointer<Void> Function(Pointer<Uint8>, Size, Pointer<Pointer<Utf8>>);

typedef _KeyringDeserialiseCall =
    Pointer<Void> Function(Pointer<Uint8>, int, Pointer<Pointer<Utf8>>);

typedef _KeyringUnlockWithDeviceNative =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _KeyringUnlockWithDeviceCall =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, int);
