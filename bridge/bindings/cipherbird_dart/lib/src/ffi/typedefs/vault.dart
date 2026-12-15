part of '../../cipher_bird.dart';

typedef _VaultCreateC =
    Int32 Function(
      Pointer<Uint8> masterKey,
      Size mkLen,
      Int32 kdfPreset,
      Pointer<Pointer<Void>> out,
    );
typedef _VaultCreateDart =
    int Function(
      Pointer<Uint8> masterKey,
      int mkLen,
      int kdfPreset,
      Pointer<Pointer<Void>> out,
    );
typedef _VaultFromEntropyC =
    Int32 Function(
      Pointer<Void> entropy,
      Int32 kdfPreset,
      Pointer<Pointer<Void>> out,
    );
typedef _VaultFromEntropyDart =
    int Function(
      Pointer<Void> entropy,
      int kdfPreset,
      Pointer<Pointer<Void>> out,
    );
typedef _VaultSealC =
    Int32 Function(
      Pointer<Void> vault,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _VaultSealDart =
    int Function(
      Pointer<Void> vault,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Utf8> aad,
      Pointer<CipherBirdPacket> out,
    );
typedef _VaultSealBoostedC =
    Int32 Function(
      Pointer<Void> vault,
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Utf8> aad,
      Pointer<Void> boost,
      Pointer<CipherBirdPacket> out,
    );
typedef _VaultSealBoostedDart =
    int Function(
      Pointer<Void> vault,
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Utf8> aad,
      Pointer<Void> boost,
      Pointer<CipherBirdPacket> out,
    );
typedef _VaultOpenC =
    Int32 Function(
      Pointer<Void> vault,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
typedef _VaultOpenDart =
    int Function(
      Pointer<Void> vault,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<CipherBirdBuffer> out,
    );
