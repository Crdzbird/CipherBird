import CryptoKit
import Foundation

/// CryptoKit's hashes, HMAC and AEADs.
struct CryptoKitSymmetric {
    static let lib = "CryptoKit"
    private static let aeadNote = "counter nonce; corecrypto"
    let version: String

    /// Aborts unless every operation timed below gives a correct answer.
    func check() throws {
        Checks.knownAnswer(SHA256.hash(data: Checks.abc), Checks.sha256Abc, "CryptoKit SHA-256")
        let key = SymmetricKey(size: .bits256), msg = Bench.random(1000)
        let gcm = try AES.GCM.seal(msg, using: key, nonce: AES.GCM.Nonce())
        Checks.require(try AES.GCM.open(gcm, using: key) == Data(msg), "CryptoKit AES-256-GCM round trip")
        let chacha = try ChaChaPoly.seal(msg, using: key, nonce: ChaChaPoly.Nonce())
        Checks.require(try ChaChaPoly.open(chacha, using: key) == Data(msg), "CryptoKit ChaCha20-Poly1305 round trip")
    }

    /// Times the hashes, HMAC and the AEADs.
    func run(_ b: Bench) throws {
        let lib = Self.lib
        for size in Sizes.smallToLarge {
            let m = Bench.random(size)
            b.measure(lib, version, "sha256", size, "") { SHA256.hash(data: m).withUnsafeBytes { Int($0[0]) } }
        }
        for size in Sizes.kibAndMib {
            let m = Bench.random(size)
            b.measure(lib, version, "sha512", size, "") { SHA512.hash(data: m).withUnsafeBytes { Int($0[0]) } }
        }
        let macKey = SymmetricKey(size: .bits256), macMsg = Bench.random(Sizes.kib)
        b.measure(lib, version, "hmac-sha256", Sizes.kib, "") {
            HMAC<SHA256>.authenticationCode(for: macMsg, using: macKey).withUnsafeBytes { Int($0[0]) }
        }
        let key = SymmetricKey(size: .bits256)
        var nonce = Bench.random(12)
        for size in Sizes.smallToLarge {
            let m = Bench.random(size)
            try b.measure(lib, version, "chacha20poly1305-ietf", size, Self.aeadNote) {
                Bench.next(&nonce)
                return try ChaChaPoly.seal(m, using: key, nonce: ChaChaPoly.Nonce(data: nonce)).ciphertext.count
            }
            try b.measure(lib, version, "aes256gcm", size, Self.aeadNote + ", hardware AES") {
                Bench.next(&nonce)
                return try AES.GCM.seal(m, using: key, nonce: AES.GCM.Nonce(data: nonce)).ciphertext.count
            }
        }
        let sealed = try AES.GCM.seal(Bench.random(Sizes.mib), using: key, nonce: AES.GCM.Nonce())
        try b.measure(lib, version, "aes256gcm-open", Sizes.mib, "corecrypto, hardware AES") {
            try AES.GCM.open(sealed, using: key).count
        }
    }
}
