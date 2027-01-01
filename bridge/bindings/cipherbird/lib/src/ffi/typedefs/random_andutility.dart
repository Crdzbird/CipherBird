part of '../../cipher_bird.dart';

typedef _RandomBytesC = Int32 Function(Size n, Pointer<CipherBirdBuffer> out);
typedef _RandomBytesDart = int Function(int n, Pointer<CipherBirdBuffer> out);
typedef _TrueRandomAvailableC = Int32 Function();
typedef _TrueRandomAvailableDart = int Function();
typedef _SecureEqualC =
    Int32 Function(Pointer<Uint8> a, Size aLen, Pointer<Uint8> b, Size bLen);
typedef _SecureEqualDart =
    int Function(Pointer<Uint8> a, int aLen, Pointer<Uint8> b, int bLen);
