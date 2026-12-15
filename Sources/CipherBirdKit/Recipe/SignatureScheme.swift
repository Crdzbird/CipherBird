import Foundation

/// How a ``CipherBirdRecipe`` signs and verifies the plaintext. Adopt it
/// for another algorithm; a scheme that holds only a public key throws from
/// ``sign(_:)``. The signature is made before encryption, so it stays
/// confidential.
public protocol SignatureScheme: Sendable {
    /// The id recorded in the envelope header. Built-ins use 1 and 2; custom
    /// schemes use 128 to 255.
    var id: UInt8 { get }

    /// A short name for ``CipherBirdRecipe/describe()`` and error messages.
    var label: String { get }

    /// Signs a message.
    ///
    /// - Parameter message: The plaintext.
    /// - Returns: The signature.
    /// - Throws: An error when the scheme cannot sign, such as one holding
    ///   only a public key.
    func sign(_ message: Data) throws -> Data

    /// Checks a signature.
    ///
    /// - Parameters:
    ///   - message: The plaintext.
    ///   - signature: The signature.
    /// - Returns: `true` only for a valid signature.
    func verify(_ message: Data, signature: Data) -> Bool
}
