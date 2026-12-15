import CipherBird
import Foundation

extension CipherBird {
    /// A fresh hybrid KEM key pair: X25519 and ML-KEM-768 together, so the
    /// shared secret stays safe while either one is unbroken. The
    /// recommended key exchange for data that must stay secret for years.
    ///
    /// Keys and ciphertexts are the X25519 part (32 bytes) followed by the
    /// ML-KEM-768 part. This is the library's own combiner, not X-Wing and
    /// not the TLS hybrid; see ``xwingKeygen()`` for X-Wing.
    ///
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/hybrid``.
    public static func hybridKemKeygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_hybrid_kem_keygen($0) }
    }

    /// Encapsulates a fresh shared secret to a hybrid KEM public key.
    ///
    /// - Parameter publicKey: The recipient's hybrid public key.
    /// - Returns: The ciphertext to send and the 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func hybridKemEncapsulate(publicKey: some ContiguousBytes) throws -> Encapsulation {
        try Engine.borrow(publicKey) { p, n in try Engine.encapsulation { cipherbird_hybrid_kem_encapsulate(p, n, $0) } }
    }

    /// Recovers the shared secret from a hybrid KEM ciphertext.
    ///
    /// - Parameters:
    ///   - ciphertext: The ciphertext from ``hybridKemEncapsulate(publicKey:)``.
    ///   - secretKey: Your hybrid secret key.
    /// - Returns: The 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   ciphertext or key of the wrong size.
    public static func hybridKemDecapsulate(ciphertext: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> SecretBytes {
        try decapsulate(ciphertext, secretKey, cipherbird_hybrid_kem_decapsulate)
    }

    /// A fresh X25519 plus sntrup761 hybrid key pair: the same idea as
    /// ``hybridKemKeygen()`` with Streamlined NTRU Prime, a lattice family
    /// different from ML-KEM, for diversity. Not wire-compatible with
    /// OpenSSH's sntrup761x25519-sha512.
    ///
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks it.
    public static func sntrupX25519Keygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_sntrup_x25519_keygen($0) }
    }

    /// Encapsulates a fresh shared secret to an X25519 plus sntrup761 public
    /// key.
    ///
    /// - Parameter publicKey: The recipient's public key.
    /// - Returns: The ciphertext to send and the 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func sntrupX25519Encapsulate(publicKey: some ContiguousBytes) throws -> Encapsulation {
        try Engine.borrow(publicKey) { p, n in try Engine.encapsulation { cipherbird_sntrup_x25519_encapsulate(p, n, $0) } }
    }

    /// Recovers the shared secret from an X25519 plus sntrup761 ciphertext.
    ///
    /// - Parameters:
    ///   - ciphertext: The ciphertext from ``sntrupX25519Encapsulate(publicKey:)``.
    ///   - secretKey: Your secret key.
    /// - Returns: The 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   ciphertext or key of the wrong size.
    public static func sntrupX25519Decapsulate(ciphertext: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> SecretBytes {
        try decapsulate(ciphertext, secretKey, cipherbird_sntrup_x25519_decapsulate)
    }

    /// A fresh X-Wing key pair (draft-connolly-cfrg-xwing-kem-11):
    /// ML-KEM-768 and X25519 with the draft's combiner, interoperable with
    /// other X-Wing implementations.
    ///
    /// - Returns: A 1216-byte public key and a 32-byte secret key (the seed).
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks it.
    public static func xwingKeygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_xwing_keygen($0) }
    }

    /// The X-Wing key pair of a 32-byte seed.
    ///
    /// - Parameter seed: 32 secret random bytes.
    /// - Returns: The public key and the secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   seed that is not 32 bytes.
    public static func xwingKeypairFromSeed(_ seed: some ContiguousBytes) throws -> KeyPair {
        try Engine.borrow(seed) { s, n in try Engine.keyPair { cipherbird_xwing_keypair_from_seed(s, n, $0) } }
    }

    /// Encapsulates a fresh shared secret to an X-Wing public key.
    ///
    /// - Parameter publicKey: The recipient's 1216-byte public key.
    /// - Returns: A 1120-byte ciphertext and the 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func xwingEncapsulate(publicKey: some ContiguousBytes) throws -> Encapsulation {
        try Engine.borrow(publicKey) { p, n in try Engine.encapsulation { cipherbird_xwing_encapsulate(p, n, $0) } }
    }

    /// Recovers the shared secret from an X-Wing ciphertext.
    ///
    /// - Parameters:
    ///   - ciphertext: The 1120-byte ciphertext.
    ///   - secretKey: Your 32-byte secret key.
    /// - Returns: The 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   ciphertext or key of the wrong size.
    public static func xwingDecapsulate(ciphertext: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> SecretBytes {
        try decapsulate(ciphertext, secretKey, cipherbird_xwing_decapsulate)
    }

    /// Runs a C decapsulation over a borrowed ciphertext and secret key.
    private static func decapsulate(_ ciphertext: some ContiguousBytes, _ secretKey: some ContiguousBytes, _ body: TwoInputCall) throws -> SecretBytes {
        try Engine.borrow(ciphertext) { c, nc in
            try Engine.borrow(secretKey) { k, nk in try Engine.secret { body(c, nc, k, nk, $0) } }
        }
    }
}
