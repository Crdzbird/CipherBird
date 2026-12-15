part of '../../cipher_bird.dart';

typedef _FipsEnvelopeAddPassphraseSlotNative =
    Int32 Function(Pointer<Void>, Pointer<Uint8>, Size, Uint32);

typedef _FipsEnvelopeAddPassphraseSlotCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int, int);

typedef _FipsEnvelopeAddKeySlotNative =
    Int32 Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _FipsEnvelopeAddKeySlotCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _FipsEnvelopeUnlockNative =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _FipsEnvelopeUnlockCall =
    int Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<CipherBirdBuffer>);
