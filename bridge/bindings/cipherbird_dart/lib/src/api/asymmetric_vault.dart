part of '../cipher_bird.dart';

/// AsymmetricVault operations.
extension CipherBirdAsymmetricVault on CipherBird {
  /// Generate a full asymmetric key bundle (X25519 + Ed25519).
  AsymBundleResult asymBundleGenerate() => _out(
    calloc<CipherBirdAsymBundle>(),
    _vault.asymBundleGenerate,
    (o) => _extractBundle(o.ref),
  );

  /// Asymmetric vault seal: sender encrypts for recipient with signature.
  Packet asymVaultSeal(
    AsymBundleResult sender,
    Uint8List recipientBoxPub,
    Uint8List plaintext,
    String aad,
  ) => _vaultWithBundle(
    sender,
    (cs) => _vaultWithAad(
      aad,
      (caad) => _withNativeAll(
        [recipientBoxPub, plaintext],
        (p) => _packet(
          (out) => _vault.asymVaultSeal(
            cs,
            p[0],
            recipientBoxPub.length,
            p[1],
            plaintext.length,
            caad,
            out,
          ),
        ),
      ),
    ),
  );
}
