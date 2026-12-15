import CipherBird
import Foundation

/// A 32-byte full-entropy key used as the root key as it is (id 0), such as
/// a KEM shared secret or a key from ``CipherBird/symKeygen()``.
public struct RawKeySource: KeySource, BuiltinPart {
    private let key: SecretBytes

    /// Uses `key` as the root key.
    ///
    /// - Parameter key: Exactly 32 bytes.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for
    ///   any other length.
    public init(_ key: some ContiguousBytes) throws {
        let secret = SecretBytes(key)
        guard secret.count == 32 else {
            throw CipherBirdError(status: .argument, message: "root key must be exactly 32 bytes, got \(secret.count)")
        }
        self.key = secret
    }

    /// 0.
    public var id: UInt8 { 0 }

    /// `raw`.
    public var label: String { "raw" }

    /// The key itself.
    public func deriveRoot(salt: Data, argon2Ops: UInt64, argon2Memory: Int) throws -> SecretBytes { key }
}

/// A passphrase stretched with Argon2id under the envelope's salt (id 1).
public struct PassphraseKeySource: KeySource, BuiltinPart {
    private let passphrase: String

    /// Derives the root key from `passphrase`.
    ///
    /// - Parameter passphrase: The passphrase, without NUL characters.
    public init(_ passphrase: String) {
        self.passphrase = passphrase
    }

    /// 1.
    public var id: UInt8 { 1 }

    /// `passphrase`.
    public var label: String { "passphrase" }

    /// Argon2id of the passphrase and salt at the recipe's cost.
    public func deriveRoot(salt: Data, argon2Ops: UInt64, argon2Memory: Int) throws -> SecretBytes {
        try CipherBird.argon2idDerive(passphrase, salt: salt, ops: argon2Ops, mem: argon2Memory)
    }
}

/// The key derived deterministically from a media file (id 2): "the file is
/// the key". The same file always gives the same key.
public struct KeyFileSource: KeySource, BuiltinPart {
    private let path: String

    /// Derives the root key from the file at `path`.
    ///
    /// - Parameter path: A photo, audio or video file.
    public init(_ path: String) {
        self.path = path
    }

    /// 2.
    public var id: UInt8 { 2 }

    /// `keyFile`.
    public var label: String { "keyFile" }

    /// The deterministic media key of the file.
    public func deriveRoot(salt: Data, argon2Ops: UInt64, argon2Memory: Int) throws -> SecretBytes {
        try Engine.ready()
        var handle: CryptoEntropyHandle?
        try Engine.cString(Data(path.utf8), "path") { try Engine.check(cipherbird_entropy_from_file_deterministic($0, &handle)) }
        defer { cipherbird_entropy_free(handle) }
        return try Engine.secret { cipherbird_entropy_symmetric_key(handle, $0) }
    }
}

/// The key derived deterministically from media bytes held in memory (id 3),
/// the in-memory counterpart of ``KeyFileSource``.
public struct KeyBytesSource: KeySource, BuiltinPart {
    private let media: Data

    /// Derives the root key from `media`.
    ///
    /// - Parameter media: The bytes of a photo, audio or video file.
    public init(_ media: Data) {
        self.media = media
    }

    /// 3.
    public var id: UInt8 { 3 }

    /// `keyBytes`.
    public var label: String { "keyBytes" }

    /// The deterministic media key of the bytes.
    public func deriveRoot(salt: Data, argon2Ops: UInt64, argon2Memory: Int) throws -> SecretBytes {
        try Engine.ready()
        var handle: CryptoEntropyHandle?
        try Engine.borrow(media) { m, n in try Engine.check(cipherbird_entropy_from_bytes(m, n, 1, 1.0, 1, &handle)) }
        defer { cipherbird_entropy_free(handle) }
        return try Engine.secret { cipherbird_entropy_symmetric_key(handle, $0) }
    }
}
