import CipherBird
import Foundation

/// The CipherBird engine from Swift: every operation is a static function
/// that takes and returns `Data`, throws ``CipherBirdError`` on failure and
/// returns secrets as ``SecretBytes``.
///
/// ```swift
/// import CipherBirdKit
///
/// let key = try CipherBird.symKeygen()
/// let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
/// let opened = try CipherBird.xchacha20Decrypt(sealed, key: key)
/// ```
///
/// The engine starts on the first call; ``initialize()`` starts it ahead of
/// time and reports a problem early. Every function is safe to call from any
/// thread. Byte inputs accept any `ContiguousBytes`: `Data`, `[UInt8]` or a
/// ``SecretBytes``.
public enum CipherBird {
    /// Starts the engine and checks that it speaks the C ABI this package
    /// was written for. Optional: every other function does it on first use.
    ///
    /// - Throws: ``CipherBirdError`` if the engine fails to start, or with
    ///   ``CipherBirdStatus/unavailable`` if its ABI major version is not 4.
    public static func initialize() throws {
        try Engine.ready()
    }

    /// The engine's version, such as `4.0.0`.
    public static var version: String { String(cString: cipherbird_version()) }

    /// The engine's C ABI version: the major version in the high 16 bits and
    /// the minor in the low 16 bits. This package needs major 4.
    public static var abiVersion: UInt32 { cipherbird_abi_version() }

    /// The algorithm families the engine was built with.
    public static var features: Set<EngineFeature> {
        let bits = cipherbird_features()
        return Set(EngineFeature.allCases.filter { bits & $0.bit != 0 })
    }

    /// Cryptographically secure random bytes from the operating system's
    /// generator.
    ///
    /// - Parameter count: How many bytes.
    /// - Returns: `count` random bytes.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func randomBytes(_ count: Int) throws -> Data {
        try Engine.data { cipherbird_random_bytes(count, $0) }
    }

    /// Whether this platform can measure physical noise for
    /// ``trueRandomBytes(_:)``.
    public static var trueRandomAvailable: Bool {
        cipherbird_true_random_available() == 1
    }

    /// Random bytes made from physical noise measured during the call: the
    /// processor's timing, health-tested, extracted and mixed with the
    /// system generator, so the result is never weaker than
    /// ``randomBytes(_:)``. It takes about 2 ms plus 1 ms per 32 bytes and
    /// keeps a second core busy meanwhile: use it for keys and seeds.
    ///
    /// - Parameter count: How many bytes, 1 to 65536.
    /// - Returns: `count` bytes.
    /// - Throws: ``CipherBirdError`` if `count` is out of range, the
    ///   platform cannot measure noise, or the noise fails its tests.
    public static func trueRandomBytes(_ count: Int) throws -> Data {
        try Engine.data { cipherbird_true_random_bytes(count, $0) }
    }

    /// Compares two byte strings in constant time, for MACs, tags and
    /// tokens.
    ///
    /// - Parameters:
    ///   - a: The first byte string.
    ///   - b: The second byte string.
    /// - Returns: `true` if both have the same length and bytes.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func secureEqual(_ a: some ContiguousBytes, _ b: some ContiguousBytes) throws -> Bool {
        try Engine.ready()
        return try Engine.borrow(a) { pa, na in
            try Engine.borrow(b) { pb, nb in
                try Engine.verified(cipherbird_secure_equal(pa, na, pb, nb))
            }
        }
    }
}
