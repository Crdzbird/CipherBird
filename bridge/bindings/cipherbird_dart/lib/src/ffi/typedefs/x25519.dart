part of '../../cipher_bird.dart';

typedef _X25519KeygenC = Int32 Function(Pointer<CipherBirdKeyPair> out);
typedef _X25519KeygenDart = int Function(Pointer<CipherBirdKeyPair> out);
typedef _X25519SharedSecretC =
    Int32 Function(
      Pointer<Uint8> ourSecret,
      Size ourLen,
      Pointer<Uint8> theirPublic,
      Size theirLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _X25519SharedSecretDart =
    int Function(
      Pointer<Uint8> ourSecret,
      int ourLen,
      Pointer<Uint8> theirPublic,
      int theirLen,
      Pointer<CipherBirdBuffer> out,
    );
