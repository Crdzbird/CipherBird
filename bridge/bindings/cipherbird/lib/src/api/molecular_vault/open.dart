part of '../../cipher_bird.dart';

/// MolecularVault - maximum-assurance layered encryption.
///
/// A cascade of XChaCha20-Poly1305 + AES-256-GCM-SIV under a key-committing
/// outer layer, keyed by Argon2id(passphrase) or a 32-byte full-entropy master
/// (e.g. from the hybrid KEM). Composition of vetted primitives only - no new
/// cryptography. Requires the native library built with OpenSSL.
extension CipherBirdMolecularOpen on CipherBird {
  /// Open a passphrase-sealed envelope. A wrong passphrase, wrong [aad], or any
  /// tampering throws (fails closed) rather than returning garbage.
  Uint8List molecularOpen(
    Uint8List envelope,
    String passphrase, {
    Uint8List? aad,
  }) {
    final bytes = utf8.encode(passphrase);
    try {
      return molecularOpenBytes(envelope, bytes, aad: aad);
    } finally {
      bytes.wipe();
    }
  }

  /// [molecularOpen] with the passphrase as UTF-8 bytes the caller can wipe.
  Uint8List molecularOpenBytes(
    Uint8List envelope,
    Uint8List passphrase, {
    Uint8List? aad,
  }) {
    final cpw = _toNativeZ(passphrase);
    try {
      return _withNativeAll(
        [envelope, aad ?? Uint8List(0)],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_molecular_open',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Utf8>,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Utf8>,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(p[0], envelope.length, cpw, p[1], aad?.length ?? 0, out),
        ),
      );
    } finally {
      calloc.free(cpw);
    }
  }
}
