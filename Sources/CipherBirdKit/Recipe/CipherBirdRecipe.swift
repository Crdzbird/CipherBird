import Foundation

/// A composable protection pipeline: describe it once, then ``seal(_:)``
/// and ``open(_:)`` with the same recipe. The envelope carries its own
/// description, and it is the same format in every CipherBird binding: an
/// envelope sealed in Swift opens in Dart, Node or Go.
///
/// ```swift
/// let recipe = try CipherBird.recipe(.high).withKey(key)
/// let envelope = try recipe.seal(Data("secret".utf8))
/// let plaintext = try recipe.open(envelope)
/// ```
///
/// Composition only: every step is an existing operation. What the recipe
/// adds is the plumbing that is easy to get wrong: each layer gets its own
/// HKDF key, the header is authenticated by every layer, the order (sign,
/// encrypt, correct) is fixed, and everything fails closed. Every part is
/// replaceable: see ``ProtectionLayer``, ``KeySource`` and
/// ``SignatureScheme``; ids 0 to 127 are reserved for the built-ins.
///
/// A recipe is a mutable builder: configure it on one thread, then use it
/// from one thread at a time.
public final class CipherBirdRecipe {
    /// The profile the recipe started from.
    public let profile: SecurityProfile

    var layers: [any ProtectionLayer]
    var source: (any KeySource)?
    var signer: (any SignatureScheme)?
    var verifier: (any SignatureScheme)?
    var verifierKey: Data?
    var fec: FecScheme = .none
    var argon2Ops: UInt64
    var argon2Memory: Int

    /// A recipe at a profile's settings; every part stays replaceable.
    ///
    /// - Parameter profile: The starting profile; ``SecurityProfile/balanced``
    ///   by default.
    public init(_ profile: SecurityProfile = .balanced) {
        self.profile = profile
        layers = profile.cascade
        argon2Ops = profile.argon2Ops
        argon2Memory = profile.argon2Memory
    }

    /// Makes a custom layer known by id, so envelopes that use it can be
    /// opened. Needed on the opening side as well as the sealing side.
    ///
    /// - Parameter layer: A layer with an id from 128 to 255.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   reserved id, or an id registered under another wire name.
    public static func register(layer: any ProtectionLayer) throws {
        try LayerRegistry.shared.register(layer)
    }

    /// Uses any key source, built-in or custom.
    ///
    /// - Parameter source: The source of the root key.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   custom source with a reserved id.
    @discardableResult
    public func withKeySource(_ source: any KeySource) throws -> CipherBirdRecipe {
        try requireValidId(source, source.id, "key source")
        self.source = source
        return self
    }

    /// Derives the root key from a passphrase with Argon2id, at the
    /// profile's cost unless ``argon2Cost(ops:memoryBytes:)`` changes it.
    ///
    /// - Parameter passphrase: The passphrase.
    /// - Returns: This recipe.
    @discardableResult
    public func withPassphrase(_ passphrase: String) -> CipherBirdRecipe {
        source = PassphraseKeySource(passphrase)
        return self
    }

    /// Uses a 32-byte full-entropy key as the root key.
    ///
    /// - Parameter key: Exactly 32 bytes.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for
    ///   any other length.
    @discardableResult
    public func withKey(_ key: some ContiguousBytes) throws -> CipherBirdRecipe {
        source = try RawKeySource(key)
        return self
    }

    /// Derives the root key from a media file: the file is the key.
    ///
    /// - Parameter path: A photo, audio or video file.
    /// - Returns: This recipe.
    @discardableResult
    public func withKeyFile(_ path: String) -> CipherBirdRecipe {
        source = KeyFileSource(path)
        return self
    }

    /// Derives the root key from media bytes held in memory.
    ///
    /// - Parameter media: The bytes of a photo, audio or video file.
    /// - Returns: This recipe.
    @discardableResult
    public func withKeyBytes(_ media: Data) -> CipherBirdRecipe {
        source = KeyBytesSource(media)
        return self
    }

    /// Replaces the cascade with exactly these layers.
    ///
    /// - Parameter layers: One or more layers, innermost first.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for an
    ///   empty list or a custom layer with a reserved id.
    @discardableResult
    public func withLayers(_ layers: [any ProtectionLayer]) throws -> CipherBirdRecipe {
        guard !layers.isEmpty else {
            throw CipherBirdError(status: .argument, message: "a recipe needs at least one layer")
        }
        for layer in layers {
            try requireValidId(layer, layer.id, "layer")
        }
        self.layers = layers
        return self
    }

    /// Adds one layer on the outside of the cascade.
    ///
    /// - Parameter layer: The layer.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   custom layer with a reserved id.
    @discardableResult
    public func addLayer(_ layer: any ProtectionLayer) throws -> CipherBirdRecipe {
        try requireValidId(layer, layer.id, "layer")
        layers.append(layer)
        return self
    }

    /// Overrides the Argon2id cost of a passphrase recipe. The cost is
    /// recorded in the envelope, so opening needs no setting.
    ///
    /// - Parameters:
    ///   - ops: Passes over memory, or nil to keep the profile's.
    ///   - memoryBytes: Memory in bytes, or nil to keep the profile's.
    /// - Returns: This recipe.
    @discardableResult
    public func argon2Cost(ops: UInt64? = nil, memoryBytes: Int? = nil) -> CipherBirdRecipe {
        argon2Ops = ops ?? argon2Ops
        argon2Memory = memoryBytes ?? argon2Memory
        return self
    }

    /// Signs the plaintext with any scheme, built-in or custom.
    ///
    /// - Parameter scheme: A scheme that can sign.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   custom scheme with a reserved id.
    @discardableResult
    public func signedWith(_ scheme: any SignatureScheme) throws -> CipherBirdRecipe {
        try requireValidId(scheme, scheme.id, "signature scheme")
        signer = scheme
        return self
    }

    /// Verifies with any scheme; required for a custom scheme.
    ///
    /// - Parameter scheme: A scheme that can verify.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   custom scheme with a reserved id.
    @discardableResult
    public func verifiedWith(_ scheme: any SignatureScheme) throws -> CipherBirdRecipe {
        try requireValidId(scheme, scheme.id, "signature scheme")
        verifier = scheme
        verifierKey = nil
        return self
    }

    /// Signs the plaintext with a built-in scheme.
    ///
    /// - Parameters:
    ///   - secretKey: An Ed25519 or hybrid signature secret key.
    ///   - algorithm: Which scheme; Ed25519 by default.
    /// - Returns: This recipe.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for
    ///   ``SignatureAlgorithm/none``.
    @discardableResult
    public func signedBy(_ secretKey: SecretBytes, algorithm: SignatureAlgorithm = .ed25519) throws -> CipherBirdRecipe {
        switch algorithm {
        case .ed25519: return try signedWith(Ed25519Signature(secretKey: secretKey))
        case .hybrid: return try signedWith(HybridSignature(secretKey: secretKey))
        case .none: throw CipherBirdError(status: .argument, message: "signedBy needs a signature algorithm")
        }
    }

    /// The public key ``open(_:)`` verifies against, for either built-in
    /// scheme (the envelope records which).
    ///
    /// - Parameter publicKey: The signer's public key.
    /// - Returns: This recipe.
    @discardableResult
    public func verifiedBy(_ publicKey: Data) -> CipherBirdRecipe {
        verifier = nil
        verifierKey = publicKey
        return self
    }

    /// Adds forward error correction to the finished envelope.
    ///
    /// - Parameter scheme: The code.
    /// - Returns: This recipe.
    @discardableResult
    public func withFec(_ scheme: FecScheme) -> CipherBirdRecipe {
        fec = scheme
        return self
    }

    /// A summary of the recipe for logs and review; never shows key bytes.
    ///
    /// - Returns: One line per part.
    public func describe() -> String {
        var out = "CipherBirdRecipe(\(profile.rawValue))\n"
        out += "  key      : \(source?.label ?? "(unset)")\n"
        out += "  layers   : \(layers.map(\.wireName).joined(separator: ", "))\n"
        out += "  signature: \(signer?.label ?? "none")\n"
        out += "  fec      : \(fec)\n"
        if source is PassphraseKeySource {
            out += "  argon2id : ops=\(argon2Ops), mem=\(argon2Memory / (1024 * 1024)) MiB\n"
        }
        return out
    }
}

extension CipherBird {
    /// A recipe at a profile's settings, the same as
    /// ``CipherBirdRecipe/init(_:)``.
    ///
    /// - Parameter profile: The starting profile; balanced by default.
    /// - Returns: A new recipe.
    public static func recipe(_ profile: SecurityProfile = .balanced) -> CipherBirdRecipe {
        CipherBirdRecipe(profile)
    }

    /// A recipe with the strongest option at every choice.
    ///
    /// - Returns: A new ``SecurityProfile/maximum`` recipe.
    public static func maximumSecurity() -> CipherBirdRecipe {
        CipherBirdRecipe(.maximum)
    }
}
