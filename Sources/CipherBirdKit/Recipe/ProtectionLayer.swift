import Foundation

/// One authenticated-encryption layer of a ``CipherBirdRecipe`` cascade.
///
/// Adopt it to add your own layer, then ``CipherBirdRecipe/register(layer:)``
/// it on the opening side too, because the envelope stores only the id. The
/// contract: ``seal(key:aad:plaintext:)`` is authenticated encryption that
/// binds `aad`, and ``open(key:aad:ciphertext:)`` throws on any change. The
/// key is fresh for each layer of each envelope.
public protocol ProtectionLayer: Sendable {
    /// The id recorded in the envelope header. Built-ins use 1 to 4; custom
    /// layers use 128 to 255.
    var id: UInt8 { get }

    /// The name that feeds this layer's key derivation; part of the wire
    /// format, so it must match on both sides.
    var wireName: String { get }

    /// Encrypts and authenticates.
    ///
    /// - Parameters:
    ///   - key: A fresh 32-byte key for this layer and envelope.
    ///   - aad: The envelope header, to bind.
    ///   - plaintext: The bytes to protect.
    /// - Returns: The sealed bytes.
    /// - Throws: Any error; the recipe passes it on.
    func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data

    /// Decrypts and checks.
    ///
    /// - Parameters:
    ///   - key: The same key ``seal(key:aad:plaintext:)`` received.
    ///   - aad: The same envelope header.
    ///   - ciphertext: The sealed bytes.
    /// - Returns: The plaintext.
    /// - Throws: An error for any modification.
    func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data
}

extension ProtectionLayer where Self == XChaCha20Layer {
    /// The built-in XChaCha20-Poly1305 layer.
    public static var xchacha20Poly1305: XChaCha20Layer { XChaCha20Layer() }
}

extension ProtectionLayer where Self == Aes256GcmLayer {
    /// The built-in AES-256-GCM layer.
    public static var aes256Gcm: Aes256GcmLayer { Aes256GcmLayer() }
}

extension ProtectionLayer where Self == CommittingLayer {
    /// The built-in key-committing AEAD layer.
    public static var committing: CommittingLayer { CommittingLayer() }
}

extension ProtectionLayer where Self == MolecularLayer {
    /// The built-in MolecularVault layer.
    public static var molecular: MolecularLayer { MolecularLayer() }
}
