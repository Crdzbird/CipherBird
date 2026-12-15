import CryptoKit
import Foundation

/// CryptoKit for the flow-* workflows. It has no Argon2id.
struct CryptoKitFlows: FlowStack {
    static let lib = CryptoKitSymmetric.lib
    let version: String
    let notes = "the hybrid KEM is X-Wing (XWingMLKEM768X25519); results copied into Swift arrays"
    private let ed = Curve25519.Signing.PrivateKey()
    private let p256 = P256.Signing.PrivateKey()
    private let kem: XWingMLKEM768X25519.PrivateKey

    init(version: String) throws {
        self.version = version
        kem = try XWingMLKEM768X25519.PrivateKey.generate()
    }

    func derive(_: String, _: [UInt8]) -> [UInt8]? { nil }
    func seal(_ key: [UInt8], _ message: [UInt8]) throws -> [UInt8] {
        Array(try AES.GCM.seal(message, using: SymmetricKey(data: key)).combined!)
    }
    func open(_ key: [UInt8], _ sealed: [UInt8]) throws -> [UInt8] {
        Array(try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: SymmetricKey(data: key)))
    }
    func sha256(_ message: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: message)) }
    func sign(_ message: [UInt8]) throws -> [UInt8] { Array(try ed.signature(for: message)) }
    func verify(_ message: [UInt8], _ signature: [UInt8]) -> Bool { ed.publicKey.isValidSignature(signature, for: message) }
    func encaps() throws -> (ct: [UInt8], key: [UInt8]) {
        let e = try kem.publicKey.encapsulate()
        return (Array(e.encapsulated), e.sharedSecret.withUnsafeBytes { Array($0) })
    }
    func decaps(_ ct: [UInt8]) throws -> [UInt8] { try kem.decapsulate(Data(ct)).withUnsafeBytes { Array($0) } }
    func signP256(_ message: [UInt8]) throws -> [UInt8] { Array(try p256.signature(for: message).rawRepresentation) }
    func verifyP256(_ message: [UInt8], _ signature: [UInt8]) throws -> Bool {
        p256.publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: message)
    }
}
