part of '../../cipher_bird.dart';

typedef _InitC = Int32 Function();
typedef _InitDart = int Function();
typedef _VersionC = Pointer<Utf8> Function();
typedef _VersionDart = Pointer<Utf8> Function();
typedef _LastErrorC = Pointer<Utf8> Function();
typedef _LastErrorDart = Pointer<Utf8> Function();
typedef _StatusNameC = Pointer<Utf8> Function(Int32 status);
typedef _StatusNameDart = Pointer<Utf8> Function(int status);
