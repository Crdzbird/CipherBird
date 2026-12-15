part of '../../cipher_bird.dart';

/// Vault operations.
extension CipherBirdVaultManagement on CipherBird {
  /// Open with entropy boost.
  Uint8List vaultOpenBoosted(
    Pointer<Void> vault,
    Packet pkt,
    String aad,
    Pointer<Void> boost,
  ) => _vaultWithAad(
    aad,
    (caad) => _vaultWithPacket(
      pkt,
      (cpkt) =>
          _buf((out) => _vault.vaultOpenBoosted(vault, cpkt, caad, boost, out)),
    ),
  );

  /// Get the vault's Ed25519 public key.
  Uint8List vaultPublicKey(Pointer<Void> vault) =>
      _buf((out) => _vault.vaultPublicKey(vault, out));

  /// Serialise a packet to flat bytes.
  Uint8List packetSerialise(Packet pkt) => _vaultWithPacket(
    pkt,
    (cpkt) => _buf((out) => _vault.packetSerialise(cpkt, out)),
  );

  /// Deserialise flat bytes to a packet.
  Packet packetDeserialise(Uint8List data) => _withNativeBytes(
    data,
    (pd, n) => _packet((out) => _vault.packetDeserialise(pd, n, out)),
  );

  /// Free a vault handle.
  void vaultFree(Pointer<Void> vault) => _vault.vaultFree(vault);
}
