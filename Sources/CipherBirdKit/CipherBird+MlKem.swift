import CipherBird
import Foundation

extension CipherBird {
    /// A fresh ML-KEM key pair (FIPS 203), post-quantum key encapsulation.
    ///
    /// - Parameter level: The parameter set; ML-KEM-768 by default.
    /// - Returns: The encapsulation (public) key and the decapsulation
    ///   (secret) key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/postQuantum``.
    public static func mlKemKeygen(_ level: MlKemLevel = .level768) throws -> KeyPair {
        try Engine.keyPair { cipherbird_ml_kem_keygen(level.rawValue, $0) }
    }

    /// Encapsulates a fresh shared secret to an ML-KEM public key.
    ///
    /// - Parameters:
    ///   - publicKey: The recipient's ML-KEM public key.
    ///   - level: The parameter set of the key; ML-KEM-768 by default.
    /// - Returns: The ciphertext to send and the 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size for `level`.
    public static func mlKemEncapsulate(publicKey: some ContiguousBytes, level: MlKemLevel = .level768) throws -> Encapsulation {
        try Engine.borrow(publicKey) { p, n in
            try Engine.encapsulation { cipherbird_ml_kem_encapsulate(p, n, level.rawValue, $0) }
        }
    }

    /// Recovers the shared secret from an ML-KEM ciphertext.
    ///
    /// ML-KEM rejects implicitly: a tampered ciphertext yields an unrelated
    /// secret rather than an error, so authenticate what the secret keys.
    ///
    /// - Parameters:
    ///   - ciphertext: The ciphertext from ``mlKemEncapsulate(publicKey:level:)``.
    ///   - secretKey: Your ML-KEM secret key.
    ///   - level: The parameter set of the key; ML-KEM-768 by default.
    /// - Returns: The 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   ciphertext or key of the wrong size.
    public static func mlKemDecapsulate(
        ciphertext: some ContiguousBytes,
        secretKey: some ContiguousBytes,
        level: MlKemLevel = .level768
    ) throws -> SecretBytes {
        try Engine.borrow(ciphertext) { c, nc in
            try Engine.borrow(secretKey) { k, nk in
                try Engine.secret { cipherbird_ml_kem_decapsulate(c, nc, k, nk, level.rawValue, $0) }
            }
        }
    }
}
