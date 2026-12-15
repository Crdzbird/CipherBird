/// The built-in signature schemes of a ``CipherBirdRecipe``, for
/// ``CipherBirdRecipe/signedBy(_:algorithm:)``.
public enum SignatureAlgorithm: UInt8, CaseIterable, Sendable {
    /// No signature: the AEAD still protects integrity, but not who sent it.
    case none = 0

    /// Ed25519.
    case ed25519 = 1

    /// Ed25519 and ML-DSA-65; a forgery needs both broken.
    case hybrid = 2
}
