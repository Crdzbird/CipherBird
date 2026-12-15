part of '../../cipher_bird.dart';

typedef _VaultOpenBoostedC =
    Int32 Function(
      Pointer<Void> vault,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<Void> boost,
      Pointer<CipherBirdBuffer> out,
    );
typedef _VaultOpenBoostedDart =
    int Function(
      Pointer<Void> vault,
      Pointer<CipherBirdPacket> packet,
      Pointer<Utf8> aad,
      Pointer<Void> boost,
      Pointer<CipherBirdBuffer> out,
    );
typedef _VaultPublicKeyC =
    Int32 Function(Pointer<Void> vault, Pointer<CipherBirdBuffer> out);
typedef _VaultPublicKeyDart =
    int Function(Pointer<Void> vault, Pointer<CipherBirdBuffer> out);
typedef _PacketSerialiseC =
    Int32 Function(
      Pointer<CipherBirdPacket> packet,
      Pointer<CipherBirdBuffer> out,
    );
typedef _PacketSerialiseDart =
    int Function(
      Pointer<CipherBirdPacket> packet,
      Pointer<CipherBirdBuffer> out,
    );
typedef _PacketDeserialiseC =
    Int32 Function(
      Pointer<Uint8> data,
      Size len,
      Pointer<CipherBirdPacket> out,
    );
typedef _PacketDeserialiseDart =
    int Function(Pointer<Uint8> data, int len, Pointer<CipherBirdPacket> out);
typedef _VaultFreeC = Void Function(Pointer<Void> vault);
typedef _VaultFreeDart = void Function(Pointer<Void> vault);
