part of '../../cipher_bird.dart';

/// MolecularVault - maximum-assurance layered encryption.
///
/// A cascade of XChaCha20-Poly1305 + AES-256-GCM-SIV under a key-committing
/// outer layer, keyed by Argon2id(passphrase) or a 32-byte full-entropy master
/// (e.g. from the hybrid KEM). Composition of vetted primitives only - no new
/// cryptography. Requires the native library built with OpenSSL.
extension CipherBirdMolecularSealWithKey on CipherBird {
  /// Seal under a 32-byte full-entropy [masterKey] (e.g. a hybrid-KEM shared
  /// secret). No Argon2id is applied - the key is assumed to be full-entropy.
  Uint8List molecularSealWithKey(
    Uint8List plaintext,
    Uint8List masterKey, {
    Uint8List? aad,
  }) => _withNativeAll(
    [plaintext, masterKey, aad ?? Uint8List(0)],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_molecular_seal_with_key',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            p[0],
            plaintext.length,
            p[1],
            masterKey.length,
            p[2],
            aad?.length ?? 0,
            out,
          ),
    ),
  );
}
