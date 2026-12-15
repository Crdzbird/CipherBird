part of '../cipher_bird.dart';

/// Vault operations.
extension CipherBirdVault on CipherBird {
  /// Create a vault from a 32-byte master key.
  Pointer<Void> vaultCreate(
    Uint8List masterKey, {
    KdfPreset kdfPreset = KdfPreset.interactive,
  }) => _withNativeBytes(
    masterKey,
    (pk, n) =>
        _handle((out) => _vault.vaultCreate(pk, n, kdfPreset.value, out)),
  );

  /// Create a vault from an entropy handle.
  Pointer<Void> vaultFromEntropy(
    Pointer<Void> entropy, {
    KdfPreset kdf = KdfPreset.interactive,
  }) => _handle((out) => _vault.vaultFromEntropy(entropy, kdf.value, out));

  /// Seal plaintext through the vault pipeline.
  Packet vaultSeal(Pointer<Void> vault, Uint8List plaintext, String aad) =>
      _vaultWithAad(
        aad,
        (caad) => _withNativeBytes(
          plaintext,
          (pp, n) =>
              _packet((out) => _vault.vaultSeal(vault, pp, n, caad, out)),
        ),
      );

  /// Seal with entropy boost (two-factor).
  Packet vaultSealBoosted(
    Pointer<Void> vault,
    Uint8List plaintext,
    String aad,
    Pointer<Void> boost,
  ) => _vaultWithAad(
    aad,
    (caad) => _withNativeBytes(
      plaintext,
      (pp, n) => _packet(
        (out) => _vault.vaultSealBoosted(vault, pp, n, caad, boost, out),
      ),
    ),
  );

  /// Open a vault packet.
  Uint8List vaultOpen(Pointer<Void> vault, Packet pkt, String aad) =>
      _vaultWithAad(
        aad,
        (caad) => _vaultWithPacket(
          pkt,
          (cpkt) => _buf((out) => _vault.vaultOpen(vault, cpkt, caad, out)),
        ),
      );
}
