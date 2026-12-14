part of '../cipher_bird.dart';

/// A family the engine can be built with, as `CipherBird.features` reports
/// it. Each value is one CIPHERBIRD_FEATURE_* bit of the C ABI.
enum EngineFeature {
  /// The libsodium families: hashes, AEADs, X25519, Ed25519, vault, keyring.
  classic(1 << 0),

  /// BLAKE3.
  blake3(1 << 1),

  /// ML-KEM, ML-DSA and SLH-DSA.
  postQuantum(1 << 2),

  /// AES-256-GCM-SIV, SHA-3, HPKE AES-GCM and the families built on them.
  openssl(1 << 3),

  /// The library's own hybrid KEM and signature combiners.
  hybrid(1 << 4),

  /// BLS12-381 and BBS.
  bls(1 << 5),

  /// secp256k1 and the EVM helpers.
  secp256k1(1 << 6),

  /// P-256 ECDSA (ES256).
  p256(1 << 7),

  /// Steganography and the media seals.
  stego(1 << 8),

  /// Media entropy and the live entropy source.
  mediaEntropy(1 << 9),

  /// The OpenSSL FIPS provider functions.
  fips(1 << 10),

  /// A test build with deterministic-nonce entry points; never ship one.
  testHooks(1 << 31);

  const EngineFeature(this.bit);

  /// The CIPHERBIRD_FEATURE_* bit of this family.
  final int bit;
}
