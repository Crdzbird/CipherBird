/// A coherent set of algorithm parameters, from ordinary to maximal. Every
/// parameter moves together, so a maximal KEM is never paired with a weak
/// password cost.
///
/// A ``CipherBirdRecipe`` starts from a profile; the post-quantum levels
/// are there to pass to ``CipherBird/mlKemKeygen(_:)`` and friends.
public enum SecurityProfile: String, CaseIterable, Sendable {
    /// Sound modern defaults, fast enough for interactive use.
    case balanced

    /// Stronger parameters and a two-cipher cascade.
    case high

    /// The strongest option at every choice: category-5 post-quantum
    /// parameter sets, a three-layer cascade ending in a key-committing
    /// AEAD, and a memory-hard password cost past interactive comfort.
    case maximum

    /// The ML-KEM parameter set: 768, or 1024 for ``maximum``.
    public var mlKem: MlKemLevel { self == .maximum ? .level1024 : .level768 }

    /// The ML-DSA parameter set: 65, or 87 for ``maximum``.
    public var mlDsa: MlDsaLevel { self == .maximum ? .level87 : .level65 }

    /// The SLH-DSA parameter set; ``maximum`` takes the 256-bit
    /// small-signature variant.
    public var slhDsa: SlhDsaLevel {
        switch self {
        case .balanced: return .fast128
        case .high: return .fast192
        case .maximum: return .small256
        }
    }

    /// The SLH-DSA hash family: SHA-2, or SHAKE for ``maximum``.
    public var slhDsaHash: SlhDsaHash { self == .maximum ? .shake : .sha2 }

    /// Argon2id passes over memory for a passphrase recipe: 2, 3 or 4.
    public var argon2Ops: UInt64 {
        switch self {
        case .balanced: return 2
        case .high: return 3
        case .maximum: return 4
        }
    }

    /// Argon2id memory in bytes for a passphrase recipe: 64, 256 or 512
    /// MiB. Memory is what makes each guess expensive for an attacker.
    public var argon2Memory: Int {
        switch self {
        case .balanced: return 64 * 1024 * 1024
        case .high: return 256 * 1024 * 1024
        case .maximum: return 512 * 1024 * 1024
        }
    }

    /// The AEAD cascade, innermost first.
    public var cascade: [any ProtectionLayer] {
        switch self {
        case .balanced: return [.xchacha20Poly1305]
        case .high: return [.xchacha20Poly1305, .aes256Gcm]
        case .maximum: return [.xchacha20Poly1305, .aes256Gcm, .committing]
        }
    }
}
