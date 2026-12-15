import CipherBird
import Foundation

extension CipherBird {
    /// A fresh ML-DSA key pair (FIPS 204), post-quantum signatures.
    ///
    /// - Parameter level: The parameter set; ML-DSA-65 by default.
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/postQuantum``.
    public static func mlDsaKeygen(_ level: MlDsaLevel = .level65) throws -> KeyPair {
        try Engine.keyPair { cipherbird_ml_dsa_keygen(level.rawValue, $0) }
    }

    /// Signs a message with ML-DSA.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - secretKey: The ML-DSA secret key.
    ///   - level: The parameter set of the key; ML-DSA-65 by default.
    /// - Returns: The detached signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size for `level`.
    public static func mlDsaSign(_ message: some ContiguousBytes, secretKey: some ContiguousBytes, level: MlDsaLevel = .level65) throws -> Data {
        try Engine.borrow(message) { m, n in
            try Engine.borrow(secretKey) { k, nk in try Engine.data { cipherbird_ml_dsa_sign(m, n, k, nk, level.rawValue, $0) } }
        }
    }

    /// Checks an ML-DSA signature.
    ///
    /// - Parameters:
    ///   - message: The signed bytes.
    ///   - signature: The signature.
    ///   - publicKey: The signer's ML-DSA public key.
    ///   - level: The parameter set of the key; ML-DSA-65 by default.
    /// - Returns: `true` if the signature is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func mlDsaVerify(
        _ message: some ContiguousBytes,
        signature: some ContiguousBytes,
        publicKey: some ContiguousBytes,
        level: MlDsaLevel = .level65
    ) throws -> Bool {
        try check(message, signature, publicKey) { cipherbird_ml_dsa_verify($0, $1, $2, $3, $4, $5, level.rawValue) }
    }

    /// A fresh SLH-DSA key pair (FIPS 205), hash-based signatures whose
    /// security rests only on the hash function.
    ///
    /// - Parameters:
    ///   - level: The parameter set; 128-bit fast by default.
    ///   - hash: The hash family; SHA-2 by default.
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/postQuantum``.
    public static func slhDsaKeygen(_ level: SlhDsaLevel = .fast128, hash: SlhDsaHash = .sha2) throws -> KeyPair {
        try Engine.keyPair { cipherbird_slh_dsa_keygen(level.rawValue, hash.rawValue, $0) }
    }

    /// Signs a message with SLH-DSA.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - secretKey: The SLH-DSA secret key.
    ///   - level: The parameter set of the key; 128-bit fast by default.
    ///   - hash: The hash family of the key; SHA-2 by default.
    /// - Returns: The detached signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func slhDsaSign(
        _ message: some ContiguousBytes,
        secretKey: some ContiguousBytes,
        level: SlhDsaLevel = .fast128,
        hash: SlhDsaHash = .sha2
    ) throws -> Data {
        try Engine.borrow(message) { m, n in
            try Engine.borrow(secretKey) { k, nk in
                try Engine.data { cipherbird_slh_dsa_sign(m, n, k, nk, level.rawValue, hash.rawValue, $0) }
            }
        }
    }

    /// Checks an SLH-DSA signature.
    ///
    /// - Parameters:
    ///   - message: The signed bytes.
    ///   - signature: The signature.
    ///   - publicKey: The signer's SLH-DSA public key.
    ///   - level: The parameter set of the key; 128-bit fast by default.
    ///   - hash: The hash family of the key; SHA-2 by default.
    /// - Returns: `true` if the signature is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func slhDsaVerify(
        _ message: some ContiguousBytes,
        signature: some ContiguousBytes,
        publicKey: some ContiguousBytes,
        level: SlhDsaLevel = .fast128,
        hash: SlhDsaHash = .sha2
    ) throws -> Bool {
        try check(message, signature, publicKey) {
            cipherbird_slh_dsa_verify($0, $1, $2, $3, $4, $5, level.rawValue, hash.rawValue)
        }
    }

    /// A fresh hybrid signature key pair: Ed25519 and ML-DSA-65 together, so
    /// a forgery needs both broken. Keys and signatures are the Ed25519 part
    /// followed by the ML-DSA part.
    ///
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/hybrid``.
    public static func hybridSigKeygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_hybrid_sig_keygen($0) }
    }

    /// Signs a message with both Ed25519 and ML-DSA-65.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - secretKey: The hybrid secret key.
    /// - Returns: The detached hybrid signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func hybridSigSign(_ message: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> Data {
        try call(message, secretKey, cipherbird_hybrid_sig_sign)
    }

    /// Checks a hybrid signature; both halves must hold.
    ///
    /// - Parameters:
    ///   - message: The signed bytes.
    ///   - signature: The hybrid signature.
    ///   - publicKey: The signer's hybrid public key.
    /// - Returns: `true` if both signatures are valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func hybridSigVerify(_ message: some ContiguousBytes, signature: some ContiguousBytes, publicKey: some ContiguousBytes) throws -> Bool {
        try check(message, signature, publicKey, cipherbird_hybrid_sig_verify)
    }
}
