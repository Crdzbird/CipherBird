import Foundation

/// The correctness checks every library passes before anything is timed.
enum Checks {
    /// SHA-256 of "abc" (FIPS 180-2, appendix B.1).
    static let sha256Abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    /// BLAKE3 of "abc" with a 32-byte output (the BLAKE3 reference test vectors).
    static let blake3Abc = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

    /// BLAKE2b of "abc" with a 32-byte output (RFC 7693 parameters, unkeyed).
    static let blake2b256Abc = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"

    /// The ASCII passphrase every Argon2id run derives from.
    static let password = "correct horse battery staple"

    /// The input whose SHA-256 is `sha256Abc`.
    static let abc: [UInt8] = Array("abc".utf8)

    /// Aborts the run with `what` unless `ok`.
    static func require(_ ok: Bool, _ what: String) {
        if !ok {
            FileHandle.standardError.write("correctness check failed: \(what)\n".data(using: .ascii)!)
            exit(1)
        }
    }

    /// Aborts unless `digest` is `expected`, a known answer for "abc".
    static func knownAnswer<D: Sequence>(_ digest: D, _ expected: String, _ what: String) where D.Element == UInt8 {
        require(digest.map { String(format: "%02x", $0) }.joined() == expected, "\(what)(\"abc\")")
    }
}

/// The message sizes of bench/README.md, in bytes.
enum Sizes {
    /// sha256, and every AEAD encryption.
    static let smallToLarge = [64, 1024, 1_048_576]

    /// sha512, blake2b-256 and blake3-256.
    static let kibAndMib = [1024, 1_048_576]

    /// aes256gcm-open.
    static let mib = 1_048_576

    /// The HMAC message.
    static let kib = 1024

    /// The message every signature covers.
    static let signed = 64

    /// Argon2id output length; also the secp256k1 digest length.
    static let key = 32
}
