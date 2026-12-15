part of '../../cipher_bird.dart';

typedef _StegoEmbedC =
    Int32 Function(
      Pointer<Utf8> coverPath,
      Pointer<Uint8> payload,
      Size payloadLen,
      Pointer<Utf8> outputPath,
    );
typedef _StegoEmbedDart =
    int Function(
      Pointer<Utf8> coverPath,
      Pointer<Uint8> payload,
      int payloadLen,
      Pointer<Utf8> outputPath,
    );
typedef _StegoExtractC =
    Int32 Function(Pointer<Utf8> stegoPath, Pointer<CipherBirdBuffer> out);
typedef _StegoExtractDart =
    int Function(Pointer<Utf8> stegoPath, Pointer<CipherBirdBuffer> out);
typedef _StegoCapacityC =
    Int32 Function(Pointer<Utf8> coverPath, Pointer<Size> outCapacity);
typedef _StegoCapacityDart =
    int Function(Pointer<Utf8> coverPath, Pointer<Size> outCapacity);
