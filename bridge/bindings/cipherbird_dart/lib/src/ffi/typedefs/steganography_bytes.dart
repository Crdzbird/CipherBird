part of '../../cipher_bird.dart';

typedef _StegoBytesExtractC =
    Int32 Function(
      Pointer<Uint8> stego,
      Size stegoLen,
      Uint8 format,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesExtractDart =
    int Function(
      Pointer<Uint8> stego,
      int stegoLen,
      int format,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesEmbedC =
    Int32 Function(
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 format,
      Pointer<Uint8> payload,
      Size payloadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesEmbedDart =
    int Function(
      Pointer<Uint8> cover,
      int coverLen,
      int format,
      Pointer<Uint8> payload,
      int payloadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesSealC =
    Int32 Function(
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 format,
      Pointer<Uint8> payload,
      Size payloadLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesSealDart =
    int Function(
      Pointer<Uint8> cover,
      int coverLen,
      int format,
      Pointer<Uint8> payload,
      int payloadLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesCapacityC =
    Int32 Function(
      Pointer<Uint8> cover,
      Size coverLen,
      Uint8 format,
      Pointer<Size> outCapacity,
    );
typedef _StegoBytesCapacityDart =
    int Function(
      Pointer<Uint8> cover,
      int coverLen,
      int format,
      Pointer<Size> outCapacity,
    );
