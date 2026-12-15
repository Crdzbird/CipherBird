part of '../../cipher_bird.dart';

/// EVM / Bitcoin interop: Keccak-256, RIPEMD-160 and secp256k1 ECDSA.
extension CipherBirdSecp256k1Verify on CipherBird {
  /// Verify a 64-byte [sig] (r || s) over a 32-byte [digest]. [publicKey] is
  /// 33 or 65 bytes. Low-S enforced (EIP-2 / BIP-62). Returns true if valid.
  bool secp256k1Verify(Uint8List digest, Uint8List sig, Uint8List publicKey) {
    if (digest.length != 32) {
      throw ArgumentError('secp256k1 verify: digest must be 32 bytes');
    }
    return _withNativeAll(
      [digest, sig, publicKey],
      (p) => _verified(
        _bind(
          'cipherbird_secp256k1_verify',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                ),
                int Function(
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(p[0], p[1], sig.length, p[2], publicKey.length),
      ),
    );
  }

  /// Recover the 65-byte uncompressed public key from a 32-byte [digest] and a
  /// 65-byte recoverable [sig65] (r || s || recovery_id). Ethereum's ecrecover.
  Uint8List secp256k1Recover(Uint8List digest, Uint8List sig65) {
    if (digest.length != 32) {
      throw ArgumentError('secp256k1 recover: digest must be 32 bytes');
    }
    if (sig65.length != 65) {
      throw ArgumentError(
        'secp256k1 recover: signature must be 65 bytes (r || s || recid)',
      );
    }
    return _withNativeAll(
      [digest, sig65],
      (p) => _buf(
        (out) => _bind(
          'cipherbird_secp256k1_recover',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Pointer<CipherBirdBuffer>,
                ),
                int Function(
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Pointer<CipherBirdBuffer>,
                )
              >(s),
        )(p[0], p[1], out),
      ),
    );
  }
}
