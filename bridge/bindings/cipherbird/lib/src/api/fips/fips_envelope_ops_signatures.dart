part of '../../cipher_bird.dart';

typedef _FipsEnvelopeAddPassphraseSlotNative =
    CipherBirdResult Function(Pointer<Void>, Pointer<Uint8>, Size, Uint32);

typedef _FipsEnvelopeAddPassphraseSlotCall =
    CipherBirdResult Function(Pointer<Void>, Pointer<Uint8>, int, int);

typedef _FipsEnvelopeAddKeySlotNative =
    CipherBirdResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _FipsEnvelopeAddKeySlotCall =
    CipherBirdResult Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _FipsEnvelopeUnlockWithPassphraseNative =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _FipsEnvelopeUnlockWithPassphraseCall =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, int);

typedef _FipsEnvelopeUnlockWithKeyNative =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, Size);

typedef _FipsEnvelopeUnlockWithKeyCall =
    CipherBirdBufferResult Function(Pointer<Void>, Pointer<Uint8>, int);
