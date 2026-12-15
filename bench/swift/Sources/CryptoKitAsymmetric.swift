import CryptoKit
import Foundation

/// CryptoKit's Curve25519, P-256, ML-KEM-768, ML-DSA-65 and X-Wing.
struct CryptoKitAsymmetric {
    private static let lib = CryptoKitSymmetric.lib
    let version: String

    private static func bytes(_ k: SymmetricKey) -> [UInt8] { k.withUnsafeBytes { Array($0) } }
    private static func bytes(_ s: SharedSecret) -> [UInt8] { s.withUnsafeBytes { Array($0) } }

    /// Aborts unless every operation timed below gives a correct answer.
    func check() throws {
        let m = Bench.random(Sizes.signed)
        let ed = Curve25519.Signing.PrivateKey()
        Checks.require(ed.publicKey.isValidSignature(try ed.signature(for: m), for: m), "CryptoKit Ed25519")
        let p = P256.Signing.PrivateKey()
        Checks.require(p.publicKey.isValidSignature(try p.signature(for: m), for: m), "CryptoKit P-256")
        let d = try MLDSA65.PrivateKey()
        Checks.require(d.publicKey.isValidSignature(try d.signature(for: m), for: m), "CryptoKit ML-DSA-65")
        let a = Curve25519.KeyAgreement.PrivateKey(), c = Curve25519.KeyAgreement.PrivateKey()
        Checks.require(Self.bytes(try a.sharedSecretFromKeyAgreement(with: c.publicKey))
                       == Self.bytes(try c.sharedSecretFromKeyAgreement(with: a.publicKey)), "CryptoKit X25519 agreement")
        let k = try MLKEM768.PrivateKey.generate()
        let enc = try k.publicKey.encapsulate()
        Checks.require(Self.bytes(try k.decapsulate(enc.encapsulated)) == Self.bytes(enc.sharedSecret),
                       "CryptoKit ML-KEM-768 agreement")
        let x = try XWingMLKEM768X25519.PrivateKey.generate()
        let xenc = try x.publicKey.encapsulate()
        Checks.require(Self.bytes(try x.decapsulate(xenc.encapsulated)) == Self.bytes(xenc.sharedSecret),
                       "CryptoKit X-Wing agreement")
    }

    /// Times every asymmetric operation CryptoKit offers from the list.
    func run(_ b: Bench) throws {
        let lib = Self.lib, n = Sizes.signed, m = Bench.random(n)
        let ed = Curve25519.Signing.PrivateKey(), es = try ed.signature(for: m)
        let edNote = "randomized signatures; corecrypto"
        b.measure(lib, version, "ed25519-keygen", 0, "corecrypto") { Curve25519.Signing.PrivateKey().rawRepresentation.count }
        try b.measure(lib, version, "ed25519-sign", n, edNote) { try ed.signature(for: m).count }
        b.measure(lib, version, "ed25519-verify", n, "corecrypto") { ed.publicKey.isValidSignature(es, for: m) ? 1 : 0 }
        let a = Curve25519.KeyAgreement.PrivateKey(), peer = Curve25519.KeyAgreement.PrivateKey().publicKey
        try b.measure(lib, version, "x25519", 0, "corecrypto") {
            try a.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Int($0[0]) }
        }
        let p = P256.Signing.PrivateKey(), ps = try p.signature(for: m)
        try b.measure(lib, version, "p256-sign", n, "raw r||s, randomized nonce; corecrypto") {
            try p.signature(for: m).rawRepresentation.count
        }
        b.measure(lib, version, "p256-verify", n, "corecrypto") { p.publicKey.isValidSignature(ps, for: m) ? 1 : 0 }
        let k = try MLKEM768.PrivateKey.generate(), ct = try k.publicKey.encapsulate().encapsulated
        try b.measure(lib, version, "mlkem768-keygen", 0, "") { try MLKEM768.PrivateKey.generate().publicKey.rawRepresentation.count }
        try b.measure(lib, version, "mlkem768-encaps", 0, "") { try k.publicKey.encapsulate().encapsulated.count }
        try b.measure(lib, version, "mlkem768-decaps", 0, "") { try k.decapsulate(ct).bitCount }
        let d = try MLDSA65.PrivateKey(), ds = try d.signature(for: m)
        try b.measure(lib, version, "mldsa65-keygen", 0, "") { try MLDSA65.PrivateKey().publicKey.rawRepresentation.count }
        try b.measure(lib, version, "mldsa65-sign", n, "") { try d.signature(for: m).count }
        b.measure(lib, version, "mldsa65-verify", n, "") { d.publicKey.isValidSignature(ds, for: m) ? 1 : 0 }
        let x = try XWingMLKEM768X25519.PrivateKey.generate()
        try b.measure(lib, version, "hybrid-kem-x25519-mlkem768", 0, "X-Wing combiner (XWingMLKEM768X25519)") {
            try x.decapsulate(x.publicKey.encapsulate().encapsulated).bitCount
        }
    }
}
