part of '../../cipher_bird.dart';

/// Hashing operations.
extension CipherBirdBlake3 on CipherBird {
  /// BLAKE3 keyed MAC. [key] must be exactly 32 bytes. [outLen] defaults to 32.
  Uint8List blake3Keyed(Uint8List msg, Uint8List key, {int outLen = 32}) {
    if (key.length != 32) {
      throw ArgumentError(
        'BLAKE3 keyed MAC requires a 32-byte key, got ${key.length}',
      );
    }
    final pm = _toNative(msg);
    final pk = _toNative(key);
    try {
      final fn = _bind(
        'cipherbird_blake3_keyed',
        (l, s) => l.lookupFunction<_Blake3KeyedNative, _Blake3KeyedCall>(s),
      );
      return _buf((out) => fn(pm, msg.length, pk, key.length, outLen, out));
    } finally {
      if (pm != nullptr) {
        calloc.free(pm);
      }
      if (pk != nullptr) {
        calloc.free(pk);
      }
    }
  }

  /// BLAKE3 key derivation. [context] is a hard-coded, application-unique
  /// domain-separation string; [ikm] is the input key material. [outLen]
  /// defaults to 32.
  Uint8List blake3DeriveKey(String context, Uint8List ikm, {int outLen = 32}) {
    final cc = context.toNativeUtf8();
    final pk = _toNative(ikm);
    try {
      final fn = _bind(
        'cipherbird_blake3_derive_key',
        (l, s) =>
            l.lookupFunction<_Blake3DeriveKeyNative, _Blake3DeriveKeyCall>(s),
      );
      return _buf((out) => fn(cc, pk, ikm.length, outLen, out));
    } finally {
      calloc.free(cc);
      if (pk != nullptr) {
        calloc.free(pk);
      }
    }
  }

  /// BLAKE3 hash. [outLen] is the extendable output length in bytes
  /// (defaults to 32). Pass a larger value to use BLAKE3 as an XOF.
  Uint8List blake3(Uint8List msg, {int outLen = 32}) {
    final pm = _toNative(msg);
    try {
      final fn = _bind(
        'cipherbird_blake3',
        (l, s) => l.lookupFunction<_Blake3Native, _Blake3Call>(s),
      );
      return _buf((out) => fn(pm, msg.length, outLen, out));
    } finally {
      if (pm != nullptr) {
        calloc.free(pm);
      }
    }
  }
}
