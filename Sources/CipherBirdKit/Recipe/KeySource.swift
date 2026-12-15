import Foundation

/// Where a ``CipherBirdRecipe`` gets its 32-byte root key. Adopt it for a
/// hardware token, a KMS or a keyring unlock: anything that gives the same
/// 32 bytes again when opening. The recipe refuses any other length.
public protocol KeySource: Sendable {
    /// The id recorded in the envelope header. Built-ins use 0 to 3; custom
    /// sources use 128 to 255.
    var id: UInt8 { get }

    /// A short name for ``CipherBirdRecipe/describe()`` and error messages.
    var label: String { get }

    /// The 32-byte root key.
    ///
    /// - Parameters:
    ///   - salt: 16 fresh random bytes per envelope, recorded in its header.
    ///   - argon2Ops: The recipe's Argon2id passes.
    ///   - argon2Memory: The recipe's Argon2id memory in bytes.
    /// - Returns: Exactly 32 bytes.
    /// - Throws: Any error; the recipe passes it on.
    func deriveRoot(salt: Data, argon2Ops: UInt64, argon2Memory: Int) throws -> SecretBytes
}
