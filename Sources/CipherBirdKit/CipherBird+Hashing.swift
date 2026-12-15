import CipherBird
import Foundation

extension CipherBird {
    /// SHA-256 (FIPS 180-4).
    ///
    /// - Parameter message: The bytes to hash.
    /// - Returns: The 32-byte digest.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func sha256(_ message: some ContiguousBytes) throws -> Data {
        try Engine.borrow(message) { m, n in try Engine.data { cipherbird_sha256(m, n, $0) } }
    }

    /// SHA-512 (FIPS 180-4).
    ///
    /// - Parameter message: The bytes to hash.
    /// - Returns: The 64-byte digest.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func sha512(_ message: some ContiguousBytes) throws -> Data {
        try Engine.borrow(message) { m, n in try Engine.data { cipherbird_sha512(m, n, $0) } }
    }

    /// BLAKE2b-512, unkeyed or keyed (a MAC).
    ///
    /// - Parameters:
    ///   - message: The bytes to hash.
    ///   - key: An optional key of up to 64 bytes; empty for a plain hash.
    /// - Returns: The 64-byte digest.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key longer than 64 bytes.
    public static func blake2b(_ message: some ContiguousBytes, key: some ContiguousBytes = Data()) throws -> Data {
        try call(message, key, cipherbird_blake2b)
    }

    /// BLAKE3, with an output of any length (an extendable-output function).
    ///
    /// - Parameters:
    ///   - message: The bytes to hash.
    ///   - length: The output length in bytes; 32 by default.
    /// - Returns: `length` bytes of digest.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/blake3``.
    public static func blake3(_ message: some ContiguousBytes, length: Int = 32) throws -> Data {
        try Engine.borrow(message) { m, n in try Engine.data { cipherbird_blake3(m, n, length, $0) } }
    }

    /// Keyed BLAKE3, a MAC.
    ///
    /// - Parameters:
    ///   - message: The bytes to authenticate.
    ///   - key: Exactly 32 bytes.
    ///   - length: The output length in bytes; 32 by default.
    /// - Returns: `length` bytes of MAC.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key that is not 32 bytes.
    public static func blake3Keyed(_ message: some ContiguousBytes, key: some ContiguousBytes, length: Int = 32) throws -> Data {
        try Engine.borrow(message) { m, n in
            try Engine.borrow(key) { k, kn in try Engine.data { cipherbird_blake3_keyed(m, n, k, kn, length, $0) } }
        }
    }

    /// BLAKE3 key derivation: a key for one purpose, named by `context`,
    /// from input key material.
    ///
    /// - Parameters:
    ///   - context: A fixed, application-specific string, such as
    ///     `"com.example.app 2026 session keys"`.
    ///   - ikm: The input key material.
    ///   - length: The key length in bytes; 32 by default.
    /// - Returns: The derived key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` if
    ///   `context` contains a NUL character.
    public static func blake3DeriveKey(context: String, ikm: some ContiguousBytes, length: Int = 32) throws -> SecretBytes {
        try Engine.cString(Data(context.utf8), "context") { c in
            try Engine.borrow(ikm) { i, n in try Engine.secret { cipherbird_blake3_derive_key(c, i, n, length, $0) } }
        }
    }

    /// HMAC-SHA-256 (RFC 2104).
    ///
    /// - Parameters:
    ///   - message: The bytes to authenticate.
    ///   - key: The key; at least 32 bytes.
    /// - Returns: The 32-byte MAC.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key shorter than 32 bytes.
    public static func hmacSha256(_ message: some ContiguousBytes, key: some ContiguousBytes) throws -> Data {
        try call(message, key, cipherbird_hmac_sha256)
    }

    /// Checks an HMAC-SHA-256 in constant time.
    ///
    /// - Parameters:
    ///   - message: The bytes the MAC covers.
    ///   - mac: The MAC to check.
    ///   - key: The key it was made with.
    /// - Returns: `true` if the MAC is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument, such as a
    ///   short key.
    public static func hmacSha256Verify(_ message: some ContiguousBytes, mac: some ContiguousBytes, key: some ContiguousBytes) throws -> Bool {
        try check(message, mac, key, cipherbird_hmac_sha256_verify)
    }

    /// HMAC-SHA-512 (RFC 2104).
    ///
    /// - Parameters:
    ///   - message: The bytes to authenticate.
    ///   - key: The key.
    /// - Returns: The 64-byte MAC.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func hmacSha512(_ message: some ContiguousBytes, key: some ContiguousBytes) throws -> Data {
        try call(message, key, cipherbird_hmac_sha512)
    }

    /// Checks an HMAC-SHA-512 in constant time.
    ///
    /// - Parameters:
    ///   - message: The bytes the MAC covers.
    ///   - mac: The MAC to check.
    ///   - key: The key it was made with.
    /// - Returns: `true` if the MAC is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func hmacSha512Verify(_ message: some ContiguousBytes, mac: some ContiguousBytes, key: some ContiguousBytes) throws -> Bool {
        try check(message, mac, key, cipherbird_hmac_sha512_verify)
    }
}
