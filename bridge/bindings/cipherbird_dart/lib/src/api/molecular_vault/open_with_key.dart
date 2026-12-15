part of '../../cipher_bird.dart';

/// MolecularVault - maximum-assurance layered encryption.
///
/// A cascade of XChaCha20-Poly1305 + AES-256-GCM-SIV under a key-committing
/// outer layer, keyed by Argon2id(passphrase) or a 32-byte full-entropy master
/// (e.g. from the hybrid KEM). Composition of vetted primitives only - no new
/// cryptography. Requires the native library built with OpenSSL.
extension CipherBirdMolecularOpenWithKey on CipherBird {
  /// Open a raw-key-sealed envelope.
  Uint8List molecularOpenWithKey(
    Uint8List envelope,
    Uint8List masterKey, {
    Uint8List? aad,
  }) => _withNativeAll(
    [envelope, masterKey, aad ?? Uint8List(0)],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_molecular_open_with_key',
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
            envelope.length,
            p[1],
            masterKey.length,
            p[2],
            aad?.length ?? 0,
            out,
          ),
    ),
  );
}
