import CipherBird

/// A family of algorithms the engine can be built with, as
/// ``CipherBird/features`` reports it. Each case is one
/// `CIPHERBIRD_FEATURE_*` bit of the C ABI.
///
/// A function of a family the engine lacks still exists and throws a
/// ``CipherBirdError`` with status ``CipherBirdStatus/unavailable``; check the
/// feature set first to choose a different path instead.
public enum EngineFeature: UInt32, CaseIterable, Sendable {
    /// The libsodium families: hashes, AEADs, X25519, Ed25519, vault, keyring.
    case classic = 0x1

    /// BLAKE3.
    case blake3 = 0x2

    /// ML-KEM, ML-DSA and SLH-DSA.
    case postQuantum = 0x4

    /// AES-256-GCM-SIV, SHA-3, HPKE AES-GCM and the families built on them.
    case openssl = 0x8

    /// The library's own hybrid KEM and signature combiners.
    case hybrid = 0x10

    /// BLS12-381 and BBS.
    case bls = 0x20

    /// secp256k1 and the EVM helpers.
    case secp256k1 = 0x40

    /// P-256 ECDSA (ES256).
    case p256 = 0x80

    /// Steganography and the media seals.
    case stego = 0x100

    /// Media entropy and the live entropy source.
    case mediaEntropy = 0x200

    /// The OpenSSL FIPS provider functions.
    case fips = 0x400

    /// A test build with deterministic-nonce entry points; never ship one.
    case testHooks = 0x8000_0000

    /// The `CIPHERBIRD_FEATURE_*` bit of this family.
    public var bit: UInt32 { rawValue }
}
