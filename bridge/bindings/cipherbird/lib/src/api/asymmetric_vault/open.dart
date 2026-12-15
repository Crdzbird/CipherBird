part of '../../cipher_bird.dart';

/// AsymmetricVault operations.
extension CipherBirdAsymmetricVaultOpen on CipherBird {
  /// Asymmetric vault open: recipient decrypts and verifies.
  Uint8List asymVaultOpen(
    Packet pkt,
    AsymBundleResult recipient,
    Uint8List senderSignPub,
    String aad,
  ) => _vaultWithPacket(
    pkt,
    (cpkt) => _vaultWithBundle(
      recipient,
      (cr) => _vaultWithAad(
        aad,
        (caad) => _withNativeBytes(
          senderSignPub,
          (ps, n) =>
              _buf((out) => _vault.asymVaultOpen(cpkt, cr, ps, n, caad, out)),
        ),
      ),
    ),
  );
}
