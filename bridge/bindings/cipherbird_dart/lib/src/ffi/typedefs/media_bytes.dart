part of '../../cipher_bird.dart';

typedef _MediaEntropyBytesC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Int32 deterministic,
      Double minBitsPerByte,
      Int32 requireRct,
      Pointer<Pointer<Void>> out,
    );
typedef _MediaEntropyBytesDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      int deterministic,
      double minBitsPerByte,
      int requireRct,
      Pointer<Pointer<Void>> out,
    );
typedef _MediaHealthBytesC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Size maxBytes,
      Double floorBitsPerByte,
      Pointer<CipherBirdHealthReport2> out,
    );
typedef _MediaHealthBytesDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      int maxBytes,
      double floorBitsPerByte,
      Pointer<CipherBirdHealthReport2> out,
    );
typedef _MediaKeyBytesC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _MediaKeyBytesDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _MediaSealBytesC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Pointer<Utf8> plaintext,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _MediaSealBytesDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      Pointer<Utf8> plaintext,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _MediaOpenBytesC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
typedef _MediaOpenBytesDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
