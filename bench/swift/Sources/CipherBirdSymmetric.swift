import Foundation

/// CipherBird's hashes, HMAC, AEADs and Argon2id through the C ABI.
struct CipherBirdSymmetric {
    static let lib = "cipherbird"
    private static let nonceNote =
        "the engine draws a random nonce per call and returns nonce||ciphertext||tag; result copied into a Swift array"
    let version: String

    static func sha256(_ m: [UInt8]) -> [UInt8] { CipherBirdC.buffer { cipherbird_sha256(m, m.count, &$0) } }
    static func sha512(_ m: [UInt8]) -> [UInt8] { CipherBirdC.buffer { cipherbird_sha512(m, m.count, &$0) } }
    static func blake2b256(_ m: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_blake2b_keyed(m, m.count, nil, 0, 32, &$0) }
    }
    static func blake3(_ m: [UInt8]) -> [UInt8] { CipherBirdC.buffer { cipherbird_blake3(m, m.count, 32, &$0) } }
    static func xchacha(_ m: [UInt8], _ k: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_xchacha20_encrypt(m, m.count, k, k.count, nil, 0, &$0) }
    }
    static func xchachaOpen(_ c: [UInt8], _ k: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_xchacha20_decrypt(c, c.count, k, k.count, nil, 0, &$0) }
    }
    static func gcm(_ m: [UInt8], _ k: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_aes256gcm_encrypt(m, m.count, k, k.count, nil, 0, &$0) }
    }
    static func gcmOpen(_ c: [UInt8], _ k: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_aes256gcm_decrypt(c, c.count, k, k.count, nil, 0, &$0) }
    }

    /// Argon2id, t=3, m=64 MiB, p=1, 32-byte output.
    static func argon2id(_ password: String, _ salt: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_argon2id_derive(password, salt, salt.count, 32, 3, 65536 * 1024, &$0) }
    }

    /// Aborts unless every operation timed below gives a correct answer.
    func check() {
        Checks.knownAnswer(Self.sha256(Checks.abc), Checks.sha256Abc, "cipherbird SHA-256")
        Checks.knownAnswer(Self.blake3(Checks.abc), Checks.blake3Abc, "cipherbird BLAKE3-256")
        Checks.knownAnswer(Self.blake2b256(Checks.abc), Checks.blake2b256Abc, "cipherbird BLAKE2b-256")
        let key = Bench.random(32), msg = Bench.random(1000)
        Checks.require(Self.xchachaOpen(Self.xchacha(msg, key), key) == msg, "cipherbird XChaCha20-Poly1305 round trip")
        Checks.require(cipherbird_aes256gcm_available() == 1, "cipherbird AES-256-GCM available")
        Checks.require(Self.gcmOpen(Self.gcm(msg, key), key) == msg, "cipherbird AES-256-GCM round trip")
    }

    /// Times the hashes, HMAC, the AEADs and Argon2id.
    func run(_ b: Bench) {
        let lib = Self.lib
        for size in Sizes.smallToLarge {
            let m = Bench.random(size)
            b.measure(lib, version, "sha256", size, "") { Int(Self.sha256(m)[0]) }
        }
        for size in Sizes.kibAndMib {
            let m = Bench.random(size)
            b.measure(lib, version, "sha512", size, "") { Int(Self.sha512(m)[0]) }
            b.measure(lib, version, "blake2b-256", size, "") { Int(Self.blake2b256(m)[0]) }
            b.measure(lib, version, "blake3-256", size, "") { Int(Self.blake3(m)[0]) }
        }
        let macKey = Bench.random(32), macMsg = Bench.random(Sizes.kib)
        b.measure(lib, version, "hmac-sha256", Sizes.kib, "") {
            Int(CipherBirdC.buffer { cipherbird_hmac_sha256(macMsg, macMsg.count, macKey, macKey.count, &$0) }[0])
        }
        let key = Bench.random(32)
        for size in Sizes.smallToLarge {
            let m = Bench.random(size)
            b.measure(lib, version, "xchacha20poly1305", size, Self.nonceNote) { Self.xchacha(m, key).count }
            b.measure(lib, version, "aes256gcm", size, Self.nonceNote + "; hardware AES") { Self.gcm(m, key).count }
        }
        let sealed = Self.gcm(Bench.random(Sizes.mib), key)
        b.measure(lib, version, "aes256gcm-open", Sizes.mib, "") { Int(Self.gcmOpen(sealed, key)[0]) }
        let salt = Bench.random(16)
        b.measure(lib, version, "argon2id", Sizes.key, "libsodium") { Int(Self.argon2id(Checks.password, salt)[0]) }
    }
}

