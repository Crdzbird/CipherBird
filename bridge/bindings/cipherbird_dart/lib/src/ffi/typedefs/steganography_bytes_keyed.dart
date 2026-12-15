part of '../../cipher_bird.dart';

typedef _StegoBytesDigestC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesDigestDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _StegoBytesInspectC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Uint8 format,
      Pointer<CipherBirdFileInspection> out,
    );
typedef _StegoBytesInspectDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      int format,
      Pointer<CipherBirdFileInspection> out,
    );
typedef _StegoBytesHiddenC =
    Int32 Function(
      Pointer<Uint8> media,
      Size mediaLen,
      Uint8 format,
      Pointer<CipherBirdHiddenDataReport> out,
    );
typedef _StegoBytesHiddenDart =
    int Function(
      Pointer<Uint8> media,
      int mediaLen,
      int format,
      Pointer<CipherBirdHiddenDataReport> out,
    );
