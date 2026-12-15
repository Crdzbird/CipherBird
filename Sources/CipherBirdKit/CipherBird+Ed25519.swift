import CipherBird
import Foundation

extension CipherBird {
    /// A fresh Ed25519 signing key pair (RFC 8032).
    ///
    /// - Returns: A 32-byte public key and a 64-byte secret key.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func ed25519Keygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_ed25519_keygen($0) }
    }

    /// The Ed25519 key pair of a 32-byte seed: the same seed always gives
    /// the same keys, so a seed is all that needs storing.
    ///
    /// - Parameter seed: 32 secret random bytes.
    /// - Returns: A 32-byte public key and a 64-byte secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   seed that is not 32 bytes.
    public static func ed25519KeygenFromSeed(_ seed: some ContiguousBytes) throws -> KeyPair {
        try Engine.borrow(seed) { s, n in try Engine.keyPair { cipherbird_ed25519_keygen_from_seed(s, n, $0) } }
    }

    /// Signs a message with Ed25519.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - secretKey: The 64-byte secret key.
    /// - Returns: The 64-byte detached signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   secret key that is not 64 bytes.
    public static func ed25519Sign(_ message: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> Data {
        try call(message, secretKey, cipherbird_ed25519_sign)
    }

    /// Checks an Ed25519 signature.
    ///
    /// - Parameters:
    ///   - message: The signed bytes.
    ///   - signature: The 64-byte signature.
    ///   - publicKey: The signer's 32-byte public key.
    /// - Returns: `true` if the signature is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   public key that is not 32 bytes.
    public static func ed25519Verify(_ message: some ContiguousBytes, signature: some ContiguousBytes, publicKey: some ContiguousBytes) throws -> Bool {
        try check(message, signature, publicKey, cipherbird_ed25519_verify)
    }
}
