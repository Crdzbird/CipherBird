import CipherBird
import Foundation

/// XChaCha20-Poly1305 as a recipe layer (id 1): a large random nonce and no
/// timing-sensitive tables.
public struct XChaCha20Layer: ProtectionLayer, BuiltinPart {
    /// The built-in layer.
    public init() {}

    /// 1.
    public var id: UInt8 { 1 }

    /// `xchacha20Poly1305`.
    public var wireName: String { "xchacha20Poly1305" }

    /// Seals with ``CipherBird/xchacha20Encrypt(_:key:aad:)``.
    public func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data {
        try CipherBird.xchacha20Encrypt(plaintext, key: key, aad: aad)
    }

    /// Opens with ``CipherBird/xchacha20Decrypt(_:key:aad:)``.
    public func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data {
        try CipherBird.xchacha20Decrypt(ciphertext, key: key, aad: aad)
    }
}

/// AES-256-GCM as a recipe layer (id 2): a cipher family different from
/// ChaCha.
public struct Aes256GcmLayer: ProtectionLayer, BuiltinPart {
    /// The built-in layer.
    public init() {}

    /// 2.
    public var id: UInt8 { 2 }

    /// `aes256Gcm`.
    public var wireName: String { "aes256Gcm" }

    /// Seals with ``CipherBird/aes256gcmEncrypt(_:key:aad:)``.
    public func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data {
        try CipherBird.aes256gcmEncrypt(plaintext, key: key, aad: aad)
    }

    /// Opens with ``CipherBird/aes256gcmDecrypt(_:key:aad:)``.
    public func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data {
        try CipherBird.aes256gcmDecrypt(ciphertext, key: key, aad: aad)
    }
}

/// The key-committing AEAD as a recipe layer (id 3): the ciphertext opens
/// under exactly one key.
public struct CommittingLayer: ProtectionLayer, BuiltinPart {
    /// The built-in layer.
    public init() {}

    /// 3.
    public var id: UInt8 { 3 }

    /// `committing`.
    public var wireName: String { "committing" }

    /// Seals with ``CipherBird/committingEncrypt(_:key:aad:)``.
    public func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data {
        try CipherBird.committingEncrypt(plaintext, key: key, aad: aad)
    }

    /// Opens with ``CipherBird/committingDecrypt(_:key:aad:)``.
    public func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data {
        try CipherBird.committingDecrypt(ciphertext, key: key, aad: aad)
    }
}

/// A whole MolecularVault as one recipe layer (id 4): XChaCha20-Poly1305
/// over AES-256-GCM-SIV under a key-committing outer layer.
public struct MolecularLayer: ProtectionLayer, BuiltinPart {
    /// The built-in layer.
    public init() {}

    /// 4.
    public var id: UInt8 { 4 }

    /// `molecular`.
    public var wireName: String { "molecular" }

    /// Seals with the engine's `cipherbird_molecular_seal_with_key`.
    public func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data {
        try CipherBird.call(plaintext, key, aad, cipherbird_molecular_seal_with_key)
    }

    /// Opens with the engine's `cipherbird_molecular_open_with_key`.
    public func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data {
        try CipherBird.call(ciphertext, key, aad, cipherbird_molecular_open_with_key)
    }
}
