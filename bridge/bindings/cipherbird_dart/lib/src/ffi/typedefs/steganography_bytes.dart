part of '../../cipher_bird.dart';

typedef _StegoBytesExtractC =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size, Uint8);
typedef _StegoBytesExtractDart =
    CipherBirdBufferResult Function(Pointer<Uint8>, int, int);
typedef _StegoBytesEmbedC =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Uint8,
      Pointer<Uint8>,
      Size,
    );
typedef _StegoBytesEmbedDart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      int,
      Pointer<Uint8>,
      int,
    );
typedef _StegoBytesSealC =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      Size,
      Uint8,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );
typedef _StegoBytesSealDart =
    CipherBirdBufferResult Function(
      Pointer<Uint8>,
      int,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
    );
typedef _StegoBytesCapacityC = Size Function(Pointer<Uint8>, Size, Uint8);
typedef _StegoBytesCapacityDart = int Function(Pointer<Uint8>, int, int);
typedef _StegoBytesDigestC =
    CipherBirdBufferResult Function(Pointer<Uint8>, Size);
typedef _StegoBytesDigestDart =
    CipherBirdBufferResult Function(Pointer<Uint8>, int);
typedef _StegoBytesInspectC =
    CipherBirdFileInspection Function(Pointer<Uint8>, Size, Uint8);
typedef _StegoBytesInspectDart =
    CipherBirdFileInspection Function(Pointer<Uint8>, int, int);
typedef _StegoBytesHiddenC =
    CipherBirdHiddenDataReport Function(Pointer<Uint8>, Size, Uint8);
typedef _StegoBytesHiddenDart =
    CipherBirdHiddenDataReport Function(Pointer<Uint8>, int, int);
