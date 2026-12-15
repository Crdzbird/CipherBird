import Foundation

/// A layer made of other layers: the way to compose several ciphers into one
/// custom layer. Use it directly or subclass it:
///
/// ```swift
/// final class BeltAndBraces: CascadeLayer, @unchecked Sendable {
///     init() {
///         super.init(id: 201, wireName: "belt-and-braces", layers: [.xchacha20Poly1305, .aes256Gcm])
///     }
/// }
/// ```
///
/// Each inner layer gets its own sub-key, derived with HKDF from this
/// layer's key, its index and its wire name, so nesting never puts two
/// ciphers on one key. Every inner layer binds the AAD. Cascades nest. A
/// subclass restates `@unchecked Sendable` and keeps its state immutable.
open class CascadeLayer: ProtectionLayer, @unchecked Sendable {
    /// The id recorded in the envelope header, 128 to 255.
    public let id: UInt8

    /// The name that feeds the key derivation.
    public let wireName: String

    /// The inner layers, innermost first.
    public let layers: [any ProtectionLayer]

    /// A cascade of `layers`.
    ///
    /// - Parameters:
    ///   - id: A custom id, 128 to 255.
    ///   - wireName: A name unique to this cascade.
    ///   - layers: One or more layers, innermost first.
    public init(id: UInt8, wireName: String, layers: [any ProtectionLayer]) {
        precondition(!layers.isEmpty, "CascadeLayer \(wireName) has no layers")
        self.id = id
        self.wireName = wireName
        self.layers = layers
    }

    /// Seals with every inner layer in order.
    ///
    /// - Parameters:
    ///   - key: This layer's key.
    ///   - aad: The envelope header.
    ///   - plaintext: The bytes to protect.
    /// - Returns: The sealed bytes.
    /// - Throws: An inner layer's error.
    open func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data {
        var body = plaintext
        for (index, layer) in layers.enumerated() {
            body = try layer.seal(key: subKey(key, index), aad: aad, plaintext: body)
        }
        return body
    }

    /// Opens with every inner layer in reverse order.
    ///
    /// - Parameters:
    ///   - key: This layer's key.
    ///   - aad: The envelope header.
    ///   - ciphertext: The sealed bytes.
    /// - Returns: The plaintext.
    /// - Throws: An inner layer's error, for any modification.
    open func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data {
        var body = ciphertext
        for index in layers.indices.reversed() {
            body = try layers[index].open(key: subKey(key, index), aad: aad, ciphertext: body)
        }
        return body
    }

    private func subKey(_ key: SecretBytes, _ index: Int) throws -> SecretBytes {
        try CipherBird.hkdfDerive(key, info: Data("\(wireName)/\(index)/\(layers[index].wireName)".utf8))
    }
}
