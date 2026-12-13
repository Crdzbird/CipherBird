part of '../cipher_bird.dart';

/// MolecularVault - maximum-assurance layered encryption.
///
/// A cascade of XChaCha20-Poly1305 + AES-256-GCM-SIV under a key-committing
/// outer layer, keyed by Argon2id(passphrase) or a 32-byte full-entropy master
/// (e.g. from the hybrid KEM). Composition of vetted primitives only - no new
/// cryptography. Requires the native library built with OpenSSL.
extension CipherBirdMolecular on CipherBird {
  /// Seal [plaintext] under a [passphrase]. [ops]/[mem] are the Argon2id work
  /// factors; pass 0 for either to use the library's SENSITIVE preset. Raise
  /// [mem] toward 1 << 30 (1 GiB) to make password guessing far costlier. The
  /// returned envelope is self-describing (carries the salt and parameters).
  Uint8List molecularSeal(
    Uint8List plaintext,
    String passphrase, {
    Uint8List? aad,
    int ops = 0,
    int mem = 0,
  }) {
    final bytes = utf8.encode(passphrase);
    try {
      return molecularSealBytes(plaintext, bytes, aad: aad, ops: ops, mem: mem);
    } finally {
      bytes.wipe();
    }
  }

  /// [molecularSeal] with the passphrase as UTF-8 bytes the caller can wipe.
  Uint8List molecularSealBytes(
    Uint8List plaintext,
    Uint8List passphrase, {
    Uint8List? aad,
    int ops = 0,
    int mem = 0,
  }) {
    final pp = _toNative(plaintext);
    final cpw = _toNativeZ(passphrase);
    final pa = (aad != null && aad.isNotEmpty) ? _toNative(aad) : nullptr;
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_molecular_seal',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  Size,
                  Pointer<Utf8>,
                  Pointer<Uint8>,
                  Size,
                  Uint64,
                  Size,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Uint8>,
                  int,
                  Pointer<Utf8>,
                  Pointer<Uint8>,
                  int,
                  int,
                  int,
                )
              >(s),
        )(pp, plaintext.length, cpw, pa, aad?.length ?? 0, ops, mem),
      );
    } finally {
      if (pp != nullptr) {
        calloc.free(pp);
      }
      calloc.free(cpw);
      if (pa != nullptr) {
        calloc.free(pa);
      }
    }
  }
}
