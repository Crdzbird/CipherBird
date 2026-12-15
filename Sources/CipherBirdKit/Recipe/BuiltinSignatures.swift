import Foundation

/// Ed25519 as a recipe signature (id 1): give `secretKey` to sign,
/// `publicKey` to verify, or both.
public struct Ed25519Signature: SignatureScheme, BuiltinPart {
    private let secretKey: SecretBytes?
    private let publicKey: Data?

    /// The scheme with either key or both.
    ///
    /// - Parameters:
    ///   - secretKey: The 64-byte secret key, to sign.
    ///   - publicKey: The 32-byte public key, to verify.
    public init(secretKey: SecretBytes? = nil, publicKey: Data? = nil) {
        self.secretKey = secretKey
        self.publicKey = publicKey
    }

    /// 1.
    public var id: UInt8 { 1 }

    /// `ed25519`.
    public var label: String { "ed25519" }

    /// Signs with ``CipherBird/ed25519Sign(_:secretKey:)``; throws without a
    /// secret key.
    public func sign(_ message: Data) throws -> Data {
        guard let secretKey else {
            throw CipherBirdError(status: .state, message: "Ed25519Signature has no secret key")
        }
        return try CipherBird.ed25519Sign(message, secretKey: secretKey)
    }

    /// Verifies with ``CipherBird/ed25519Verify(_:signature:publicKey:)``;
    /// false without a public key.
    public func verify(_ message: Data, signature: Data) -> Bool {
        guard let publicKey else {
            return false
        }
        return (try? CipherBird.ed25519Verify(message, signature: signature, publicKey: publicKey)) == true
    }
}

/// Ed25519 and ML-DSA-65 as a recipe signature (id 2): a forgery needs both
/// broken.
public struct HybridSignature: SignatureScheme, BuiltinPart {
    private let secretKey: SecretBytes?
    private let publicKey: Data?

    /// The scheme with either key or both.
    ///
    /// - Parameters:
    ///   - secretKey: The hybrid secret key, to sign.
    ///   - publicKey: The hybrid public key, to verify.
    public init(secretKey: SecretBytes? = nil, publicKey: Data? = nil) {
        self.secretKey = secretKey
        self.publicKey = publicKey
    }

    /// 2.
    public var id: UInt8 { 2 }

    /// `hybrid`.
    public var label: String { "hybrid" }

    /// Signs with ``CipherBird/hybridSigSign(_:secretKey:)``; throws without
    /// a secret key.
    public func sign(_ message: Data) throws -> Data {
        guard let secretKey else {
            throw CipherBirdError(status: .state, message: "HybridSignature has no secret key")
        }
        return try CipherBird.hybridSigSign(message, secretKey: secretKey)
    }

    /// Verifies with ``CipherBird/hybridSigVerify(_:signature:publicKey:)``;
    /// false without a public key.
    public func verify(_ message: Data, signature: Data) -> Bool {
        guard let publicKey else {
            return false
        }
        return (try? CipherBird.hybridSigVerify(message, signature: signature, publicKey: publicKey)) == true
    }
}
