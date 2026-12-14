namespace CipherBirdNet;

/// <summary>
/// The algorithm families an engine can be built with. The values are the
/// CIPHERBIRD_FEATURE_* bits of cipherbird_c.h; <see cref="CipherBird.Features"/>
/// reports which ones the loaded engine has.
/// </summary>
[Flags]
public enum EngineFeature : uint
{
    /// <summary>No family.</summary>
    None = 0,
    /// <summary>libsodium families: hashes, AEADs, X25519, Ed25519, vault, keyring.</summary>
    Classic = 1u << 0,
    /// <summary>BLAKE3.</summary>
    Blake3 = 1u << 1,
    /// <summary>ML-KEM, ML-DSA and SLH-DSA.</summary>
    PostQuantum = 1u << 2,
    /// <summary>AES-256-GCM-SIV, SHA-3, HPKE AES-GCM and the families built on them.</summary>
    OpenSsl = 1u << 3,
    /// <summary>The hybrid KEM and signature combiners.</summary>
    Hybrid = 1u << 4,
    /// <summary>BLS12-381 and BBS.</summary>
    Bls = 1u << 5,
    /// <summary>secp256k1 and the EVM helpers.</summary>
    Secp256k1 = 1u << 6,
    /// <summary>P-256 ECDSA (ES256).</summary>
    P256 = 1u << 7,
    /// <summary>Steganography and the media seals.</summary>
    Stego = 1u << 8,
    /// <summary>Media entropy and the live entropy source.</summary>
    MediaEntropy = 1u << 9,
    /// <summary>The OpenSSL FIPS provider functions.</summary>
    Fips = 1u << 10,
    /// <summary>A test build with deterministic-nonce entry points; never ship it.</summary>
    TestHooks = 1u << 31,
}
