part of '../../cipher_bird.dart';

typedef _MediaEntropyBytesC =
    Pointer<Void> Function(
      Pointer<Uint8>,
      Size,
      Int32,
      Double,
      Int32,
      Pointer<Pointer<Utf8>>,
    );
typedef _MediaEntropyBytesDart =
    Pointer<Void> Function(
      Pointer<Uint8>,
      int,
      int,
      double,
      int,
      Pointer<Pointer<Utf8>>,
    );
typedef _MediaHealthBytesC =
    CipherBirdHealthReport2 Function(Pointer<Uint8>, Size, Size, Double);
typedef _MediaHealthBytesDart =
    CipherBirdHealthReport2 Function(Pointer<Uint8>, int, int, double);
typedef _MediaKeyBytesC = CipherBirdBufferResult Function(Pointer<Uint8>, Size);
typedef _MediaKeyBytesDart =
    CipherBirdBufferResult Function(Pointer<Uint8>, int);
typedef _MediaSealBytesC =
    CipherBirdPacket Function(
      Pointer<Uint8>,
      Size,
      Pointer<Utf8>,
      Pointer<Utf8>,
      Pointer<Pointer<Utf8>>,
    );
typedef _MediaSealBytesDart =
    CipherBirdPacket Function(
      Pointer<Uint8>,
      int,
      Pointer<Utf8>,
      Pointer<Utf8>,
      Pointer<Pointer<Utf8>>,
    );
typedef _MediaOpenBytesC =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdPacket>,
      Pointer<Utf8>,
    );
typedef _MediaOpenBytesDart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdPacket>,
      Pointer<Utf8>,
    );
