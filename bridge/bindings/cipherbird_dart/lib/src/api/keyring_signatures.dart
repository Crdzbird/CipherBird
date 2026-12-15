part of '../cipher_bird.dart';

typedef _KeyringCreateNative = Int32 Function(Pointer<Pointer<Void>>);

typedef _KeyringCreateCall = int Function(Pointer<Pointer<Void>>);

typedef _KeyringAddDeviceSlotNative =
    Int32 Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _KeyringAddDeviceSlotCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _KeyringSlotCountNative = Size Function(Pointer<Void>);

typedef _KeyringSlotCountCall = int Function(Pointer<Void>);

typedef _KeyringSerialiseNative =
    Int32 Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _KeyringSerialiseCall =
    int Function(Pointer<Void>, Pointer<CipherBirdBuffer>);

typedef _KeyringDeserialiseNative =
    Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Void>>);

typedef _KeyringDeserialiseCall =
    int Function(Pointer<Uint8>, int, Pointer<Pointer<Void>>);

typedef _KeyringUnlockWithDeviceNative =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _KeyringUnlockWithDeviceCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);

/// How the keyring's bool-returning calls read an engine status.
extension _KeyringStatus on CipherBird {
  /// True for OK. False for the failures these calls always reported as
  /// false (a bad argument or index, a locked keyring, too many slots, an
  /// unreadable blob); throws for anything else (out of memory, internal).
  bool _keyringDone(int status) => switch (status) {
    CipherBirdStatus.ok => true,
    CipherBirdStatus.argument ||
    CipherBirdStatus.state ||
    CipherBirdStatus.limit ||
    CipherBirdStatus.format ||
    CipherBirdStatus.verify => false,
    _ => throw _failure(status),
  };
}
