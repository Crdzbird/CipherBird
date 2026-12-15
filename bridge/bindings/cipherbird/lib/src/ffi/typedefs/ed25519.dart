part of '../../cipher_bird.dart';

typedef _Ed25519KeygenC = Int32 Function(Pointer<CipherBirdKeyPair> out);
typedef _Ed25519KeygenDart = int Function(Pointer<CipherBirdKeyPair> out);
typedef _Ed25519KeygenFromSeedC =
    Int32 Function(
      Pointer<Uint8> seed,
      Size seedLen,
      Pointer<CipherBirdKeyPair> out,
    );
typedef _Ed25519KeygenFromSeedDart =
    int Function(
      Pointer<Uint8> seed,
      int seedLen,
      Pointer<CipherBirdKeyPair> out,
    );
typedef _Ed25519SignC =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<Uint8> secretKey,
      Size skLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Ed25519SignDart =
    int Function(
      Pointer<Uint8> msg,
      int msgLen,
      Pointer<Uint8> secretKey,
      int skLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Ed25519VerifyC =
    Int32 Function(
      Pointer<Uint8> msg,
      Size msgLen,
      Pointer<Uint8> sig,
      Size sigLen,
      Pointer<Uint8> publicKey,
      Size pkLen,
    );
typedef _Ed25519VerifyDart =
    int Function(
      Pointer<Uint8> msg,
      int msgLen,
      Pointer<Uint8> sig,
      int sigLen,
      Pointer<Uint8> publicKey,
      int pkLen,
    );
