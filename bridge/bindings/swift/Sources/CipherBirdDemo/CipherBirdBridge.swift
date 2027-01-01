import Foundation
import Observation
import CipherBirdC

/// The status codes of the CipherBird C ABI v4, one case per CIPHERBIRD_*
/// constant in cipherbird_c.h. A newer engine may add codes; an unknown
/// nonzero code is still a failure and has no case here.
enum CipherBirdStatus: Int32 {
    case ok = 0
    case argument = 1
    case verify = 2
    case format = 3
    case unavailable = 4
    case nomem = 5
    case buffer = 6
    case state = 7
    case io = 8
    case limit = 9
    case failed = 10
    case `internal` = 11
}

/// A failed engine call. `status` is the CryptoStatus the C function returned
/// (compare it with the CIPHERBIRD_* constants or `CipherBirdStatus`),
/// `name` its constant name such as "CIPHERBIRD_E_VERIFY", and `message` the
/// text of cipherbird_last_error() read right after the call. Branch on the
/// status; the message is for people and logs.
struct CipherBirdError: LocalizedError, Equatable {
    let status: CryptoStatus
    let name: String
    let message: String

    init(status: CryptoStatus, name: String, message: String) {
        self.status = status
        self.name = name
        self.message = message
    }

    /// The status as an enum case, or nil for a code this binding does not know.
    var kind: CipherBirdStatus? { CipherBirdStatus(rawValue: status) }

    var errorDescription: String? { message.isEmpty ? name : "\(name): \(message)" }

    /// The error for a status the engine just returned, with the calling
    /// thread's cipherbird_last_error() message. Call it on the same thread,
    /// before any other engine call.
    static func engine(_ status: CryptoStatus) -> CipherBirdError {
        let message = String(cString: cipherbird_last_error())
        return CipherBirdError(
            status: status, name: String(cString: cipherbird_status_name(status)), message: message)
    }

    /// A failure raised by the app itself rather than the engine, reported as
    /// CIPHERBIRD_E_FAILED.
    static func operationFailed(_ message: String) -> CipherBirdError {
        CipherBirdError(status: CIPHERBIRD_E_FAILED, name: "CIPHERBIRD_E_FAILED", message: message)
    }
}

extension Data {
    /// Hex-encode bytes.
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    /// Truncated hex for display.
    func hexTruncated(_ maxBytes: Int = 16) -> String {
        let full = hexString
        if count <= maxBytes { return full }
        return String(full.prefix(maxBytes * 2)) + "..."
    }
}

/// Secret material with a definite end of life: `wipe()` overwrites the bytes
/// with zeros (and so does deinit), and every later access traps, so a key
/// copy cannot linger on the heap unnoticed.
final class SecretData {
    private var storage: Data
    private(set) var isWiped = false

    init(_ data: Data) { storage = data }

    /// The live bytes, not a copy.
    var bytes: Data {
        precondition(!isWiped, "cipherbird: this secret was wiped")
        return storage
    }

    var count: Int { storage.count }

    /// Overwrites the bytes with zeros. Idempotent.
    func wipe() {
        if isWiped { return }
        isWiped = true
        storage.resetBytes(in: 0..<storage.count)
    }

    deinit { wipe() }
}

/// Runs `use` with a NUL-terminated copy of a password and zeroes the copy
/// afterwards. A Swift String bridged straight to a C `const char*` leaves a
/// temporary nothing can wipe, which is why every password path goes through
/// here.
private func withPassword<T>(_ password: Data, _ use: (UnsafePointer<CChar>) throws -> T) rethrows -> T {
    var z = [UInt8](password) + [0]
    defer { for i in z.indices { z[i] = 0 } }
    return try z.withUnsafeBufferPointer { buf in
        try buf.baseAddress!.withMemoryRebound(to: CChar.self, capacity: buf.count) { try use($0) }
    }
}

private func withPassword<T>(_ password: String, _ use: (UnsafePointer<CChar>) throws -> T) rethrows -> T {
    try withPassword(Data(password.utf8), use)
}

/// Runs `body` with a pointer and length for `data`; nil passes (NULL, 0).
private func withBytes<T>(_ data: Data?, _ body: (UnsafePointer<UInt8>?, Int) throws -> T) rethrows -> T {
    guard let data else { return try body(nil, 0) }
    return try data.withUnsafeBytes { try body($0.baseAddress?.assumingMemoryBound(to: UInt8.self), data.count) }
}

/// Throws the engine's error unless the status is CIPHERBIRD_OK.
private func checked(_ status: CryptoStatus) throws {
    if status != CIPHERBIRD_OK { throw CipherBirdError.engine(status) }
}

/// The answer of a check function: CIPHERBIRD_OK is true, and any other
/// status, CIPHERBIRD_E_VERIFY or an argument error alike, is false, as the
/// Bool-returning methods of this bridge have always answered.
private func holds(_ status: CryptoStatus) -> Bool {
    status == CIPHERBIRD_OK
}

/// Copy a CryptoBuffer into Data and free the C buffer.
private func copyAndFree(_ buf: inout CryptoBuffer) -> Data {
    defer { cipherbird_buffer_free(&buf) }
    guard let ptr = buf.data, buf.len > 0 else { return Data() }
    return Data(bytes: ptr, count: buf.len)
}

/// Runs a call that writes a CryptoBuffer and returns its bytes, or throws.
private func buffer(_ call: (inout CryptoBuffer) -> CryptoStatus) throws -> Data {
    var out = CryptoBuffer()
    try checked(call(&out))
    return copyAndFree(&out)
}

/// Runs a call that writes a CryptoKeyPair. A failed keygen gives empty keys,
/// as the non-throwing keygen methods of this bridge always have.
private func keyPair(_ call: (inout CryptoKeyPair) -> CryptoStatus) -> KeyPairResult {
    var kp = CryptoKeyPair()
    _ = call(&kp)
    defer { cipherbird_keypair_free(&kp) }
    return KeyPairResult(publicKey: copyAndFree(&kp.public_key), secretKey: copyAndFree(&kp.secret_key))
}

/// Runs a call that writes an opaque handle and returns it, or throws.
private func handle(_ call: (inout OpaquePointer?) -> CryptoStatus) throws -> OpaquePointer {
    var out: OpaquePointer? = nil
    try checked(call(&out))
    guard let out else { throw CipherBirdError.operationFailed("the engine returned no handle") }
    return out
}

/// Runs a call that writes a CryptoPacket and returns it, or throws.
private func packet(_ call: (inout CryptoPacket) -> CryptoStatus) throws -> PacketResult {
    var pkt = CryptoPacket()
    try checked(call(&pkt))
    defer { cipherbird_packet_free(&pkt) }
    return PacketResult(
        ciphertext: copyAndFree(&pkt.ciphertext),
        signature: copyAndFree(&pkt.signature),
        kdfSalt: copyAndFree(&pkt.kdf_salt))
}

/// Lends a PacketResult to the engine as a borrowed CryptoPacket.
private func withPacket<T>(_ packet: PacketResult, _ body: (UnsafePointer<CryptoPacket>) throws -> T) rethrows -> T {
    try withBytes(packet.ciphertext) { ct, ctLen in
        try withBytes(packet.signature) { sig, sigLen in
            try withBytes(packet.kdfSalt) { salt, saltLen in
                var cpkt = CryptoPacket(
                    ciphertext: CryptoBuffer(data: UnsafeMutablePointer(mutating: ct), len: ctLen),
                    signature: CryptoBuffer(data: UnsafeMutablePointer(mutating: sig), len: sigLen),
                    kdf_salt: CryptoBuffer(data: UnsafeMutablePointer(mutating: salt), len: saltLen))
                return try body(&cpkt)
            }
        }
    }
}

struct KeyPairResult {
    let publicKey: Data
    let secretKey: Data
}

struct DerivedKeysResult {
    let symmetricKey: Data
    let vaultMasterKey: Data
    let signingSeed: Data
    let boxSeed: Data
    let streamKey: Data
    let rawEntropy: Data
}

struct EntropyInfoResult {
    let path: String
    let fileSize: UInt64
    let chunksRead: UInt64
    let entropyBits: Double
}

struct PacketResult {
    let ciphertext: Data
    let signature: Data
    let kdfSalt: Data
}

/// The app's gateway to the engine. Every throwing method throws
/// `CipherBirdError`, whose `status` is the engine's CryptoStatus.
@Observable
final class CipherBirdBridge {
    var isLoaded = false
    var libraryVersion: String = "unknown"

    /// Initialize the library. Call once at app launch. Throws if the engine
    /// fails to start or speaks another ABI major than 4.
    func load() throws {
        try checked(cipherbird_init())
        let major = cipherbird_abi_version() >> 16
        if major != 4 {
            throw CipherBirdError.operationFailed("engine ABI major \(major), this app needs 4")
        }
        if let v = cipherbird_version() {
            libraryVersion = String(cString: v)
        }
        isLoaded = true
    }

    func trueRandomBytes(_ n: Int) throws -> Data {
        try buffer { cipherbird_true_random_bytes(n, &$0) }
    }

    var trueRandomAvailable: Bool { cipherbird_true_random_available() == 1 }

    func randomBytes(_ n: Int) throws -> Data {
        try buffer { cipherbird_random_bytes(n, &$0) }
    }

    func blake2b(_ msg: Data, key: Data? = nil) throws -> Data {
        try withBytes(msg) { m, mLen in
            try withBytes(key) { k, kLen in
                try buffer { cipherbird_blake2b(m, mLen, k, kLen, &$0) }
            }
        }
    }

    func sha256(_ msg: Data) throws -> Data {
        try withBytes(msg) { m, mLen in try buffer { cipherbird_sha256(m, mLen, &$0) } }
    }

    func sha512(_ msg: Data) throws -> Data {
        try withBytes(msg) { m, mLen in try buffer { cipherbird_sha512(m, mLen, &$0) } }
    }

    func hmacSha512(_ msg: Data, key: Data) throws -> Data {
        try withBytes(msg) { m, mLen in
            try withBytes(key) { k, kLen in
                try buffer { cipherbird_hmac_sha512(m, mLen, k, kLen, &$0) }
            }
        }
    }

    /// The password copy handed to the engine is wiped afterwards; a Swift
    /// String itself cannot be, so prefer the Data overload for passwords
    /// held as bytes.
    func argon2idHashStr(_ password: String, ops: UInt64 = 2, mem: Int = 67108864) throws -> String {
        try argon2idHashStr(Data(password.utf8), ops: ops, mem: mem)
    }

    func argon2idHashStr(_ password: Data, ops: UInt64 = 2, mem: Int = 67108864) throws -> String {
        try withPassword(password) { pw in
            let data = try buffer { cipherbird_argon2id_hash_str(pw, ops, mem, &$0) }
            return String(data: data, encoding: .utf8) ?? ""
        }
    }

    func argon2idVerifyStr(_ password: String, phcStr: String) -> Bool {
        argon2idVerifyStr(Data(password.utf8), phcStr: phcStr)
    }

    func argon2idVerifyStr(_ password: Data, phcStr: String) -> Bool {
        withPassword(password) { pw in holds(cipherbird_argon2id_verify_str(pw, phcStr)) }
    }

    func symKeygen() throws -> Data {
        try buffer { cipherbird_sym_keygen(&$0) }
    }

    func xchacha20Encrypt(_ plaintext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(plaintext) { p, pLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_xchacha20_encrypt(p, pLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    func xchacha20Decrypt(_ ciphertext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(ciphertext) { c, cLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_xchacha20_decrypt(c, cLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    func aes256gcmAvailable() -> Bool {
        cipherbird_aes256gcm_available() == 1
    }

    func aes256gcmEncrypt(_ plaintext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(plaintext) { p, pLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_aes256gcm_encrypt(p, pLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    func aes256gcmDecrypt(_ ciphertext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(ciphertext) { c, cLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_aes256gcm_decrypt(c, cLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    func ed25519Keygen() -> KeyPairResult {
        keyPair { cipherbird_ed25519_keygen(&$0) }
    }

    func ed25519Sign(_ msg: Data, secretKey: Data) throws -> Data {
        try withBytes(msg) { m, mLen in
            try withBytes(secretKey) { s, sLen in
                try buffer { cipherbird_ed25519_sign(m, mLen, s, sLen, &$0) }
            }
        }
    }

    func ed25519Verify(_ msg: Data, sig: Data, publicKey: Data) -> Bool {
        withBytes(msg) { m, mLen in
            withBytes(sig) { s, sLen in
                withBytes(publicKey) { p, pLen in
                    holds(cipherbird_ed25519_verify(m, mLen, s, sLen, p, pLen))
                }
            }
        }
    }

    func boxKeygen() -> KeyPairResult {
        keyPair { cipherbird_box_keygen(&$0) }
    }

    func boxEncrypt(_ plaintext: Data, recipientPub: Data, senderSec: Data) throws -> Data {
        try withBytes(plaintext) { p, pLen in
            try withBytes(recipientPub) { r, rLen in
                try withBytes(senderSec) { s, sLen in
                    try buffer { cipherbird_box_encrypt(p, pLen, r, rLen, s, sLen, &$0) }
                }
            }
        }
    }

    func boxDecrypt(_ ciphertext: Data, senderPub: Data, recipientSec: Data) throws -> Data {
        try withBytes(ciphertext) { c, cLen in
            try withBytes(senderPub) { s, sLen in
                try withBytes(recipientSec) { r, rLen in
                    try buffer { cipherbird_box_decrypt(c, cLen, s, sLen, r, rLen, &$0) }
                }
            }
        }
    }

    func entropyFromFile(_ path: String, deterministic: Bool = false) throws -> CryptoEntropyHandle {
        try handle {
            deterministic
                ? cipherbird_entropy_from_file_deterministic(path, &$0)
                : cipherbird_entropy_from_file(path, &$0)
        }
    }

    /// The six derived keys; empty if the engine fails to derive them.
    func entropyDeriveAll(_ handle: CryptoEntropyHandle) -> DerivedKeysResult {
        var dk = CryptoDerivedKeys()
        _ = cipherbird_entropy_derive_all(handle, &dk)
        defer { cipherbird_derived_keys_free(&dk) }
        return DerivedKeysResult(
            symmetricKey: copyAndFree(&dk.symmetric_key),
            vaultMasterKey: copyAndFree(&dk.vault_master_key),
            signingSeed: copyAndFree(&dk.signing_seed),
            boxSeed: copyAndFree(&dk.box_seed),
            streamKey: copyAndFree(&dk.stream_key),
            rawEntropy: copyAndFree(&dk.raw_entropy))
    }

    func entropySymmetricKey(_ handle: CryptoEntropyHandle) throws -> Data {
        try buffer { cipherbird_entropy_symmetric_key(handle, &$0) }
    }

    /// Information about the harvest; zero values if the engine fails to report it.
    func entropyInfo(_ handle: CryptoEntropyHandle) -> EntropyInfoResult {
        var info = CryptoEntropyInfo()
        _ = cipherbird_entropy_info(handle, &info)
        defer { cipherbird_entropy_info_free(&info) }
        return EntropyInfoResult(
            path: info.path.map { String(cString: $0) } ?? "",
            fileSize: info.file_size,
            chunksRead: info.chunks_read,
            entropyBits: info.entropy_bits)
    }

    func entropyRefresh(_ handle: CryptoEntropyHandle) {
        _ = cipherbird_entropy_refresh(handle)
    }

    func entropyFree(_ handle: CryptoEntropyHandle) {
        cipherbird_entropy_free(handle)
    }

    func keyFromFile(_ path: String) throws -> Data {
        try buffer { cipherbird_key_from_file(path, &$0) }
    }

    func sealFromFile(_ path: String, plaintext: String, aad: String) throws -> PacketResult {
        try packet { cipherbird_seal_from_file(path, plaintext, aad, &$0) }
    }

    func openFromFile(_ path: String, packet: PacketResult, aad: String) throws -> Data {
        try withPacket(packet) { p in try buffer { cipherbird_open_from_file(path, p, aad, &$0) } }
    }

    func vaultFromEntropy(_ entropyHandle: CryptoEntropyHandle, kdf: Int32 = 0) throws -> CryptoVaultHandle {
        try handle { cipherbird_vault_from_entropy(entropyHandle, kdf, &$0) }
    }

    func vaultSeal(_ vault: CryptoVaultHandle, plaintext: Data, aad: String) throws -> PacketResult {
        try withBytes(plaintext) { p, pLen in
            try packet { cipherbird_vault_seal(vault, p, pLen, aad, &$0) }
        }
    }

    func vaultOpen(_ vault: CryptoVaultHandle, packet: PacketResult, aad: String) throws -> Data {
        try withPacket(packet) { p in try buffer { cipherbird_vault_open(vault, p, aad, &$0) } }
    }

    func vaultFree(_ vault: CryptoVaultHandle) {
        cipherbird_vault_free(vault)
    }

    func sealedboxEncrypt(_ plaintext: Data, recipientPub: Data) throws -> Data {
        try withBytes(plaintext) { p, pLen in
            try withBytes(recipientPub) { r, rLen in
                try buffer { cipherbird_sealedbox_encrypt(p, pLen, r, rLen, &$0) }
            }
        }
    }

    func sealedboxDecrypt(_ ciphertext: Data, recipientPub: Data, recipientSec: Data) throws -> Data {
        try withBytes(ciphertext) { c, cLen in
            try withBytes(recipientPub) { p, pLen in
                try withBytes(recipientSec) { s, sLen in
                    try buffer { cipherbird_sealedbox_decrypt(c, cLen, p, pLen, s, sLen, &$0) }
                }
            }
        }
    }

    func x25519Keygen() -> KeyPairResult {
        keyPair { cipherbird_x25519_keygen(&$0) }
    }

    func x25519SharedSecret(ourSecret: Data, theirPublic: Data) throws -> Data {
        try withBytes(ourSecret) { s, sLen in
            try withBytes(theirPublic) { p, pLen in
                try buffer { cipherbird_x25519_shared_secret(s, sLen, p, pLen, &$0) }
            }
        }
    }

    func hmacSha512Verify(_ msg: Data, mac: Data, key: Data) -> Bool {
        withBytes(msg) { m, mLen in
            withBytes(mac) { t, tLen in
                withBytes(key) { k, kLen in
                    holds(cipherbird_hmac_sha512_verify(m, mLen, t, tLen, k, kLen))
                }
            }
        }
    }

    func hmacSha256(_ msg: Data, key: Data) throws -> Data {
        try withBytes(msg) { m, mLen in
            try withBytes(key) { k, kLen in
                try buffer { cipherbird_hmac_sha256(m, mLen, k, kLen, &$0) }
            }
        }
    }

    func hmacSha256Verify(_ msg: Data, mac: Data, key: Data) -> Bool {
        withBytes(msg) { m, mLen in
            withBytes(mac) { t, tLen in
                withBytes(key) { k, kLen in
                    holds(cipherbird_hmac_sha256_verify(m, mLen, t, tLen, k, kLen))
                }
            }
        }
    }

    /// HKDF-SHA256 extract. `salt` may be nil for the all-zero default.
    func hkdfExtract(_ ikm: Data, salt: Data? = nil) throws -> Data {
        try withBytes(ikm) { i, iLen in
            try withBytes(salt) { s, sLen in
                try buffer { cipherbird_hkdf_extract(s, sLen, i, iLen, &$0) }
            }
        }
    }

    /// HKDF-SHA256 expand. `info` may be nil.
    func hkdfExpand(_ prk: Data, info: Data? = nil, outLen: Int = 32) throws -> Data {
        try withBytes(prk) { p, pLen in
            try withBytes(info) { f, fLen in
                try buffer { cipherbird_hkdf_expand(p, pLen, f, fLen, outLen, &$0) }
            }
        }
    }

    /// HKDF-SHA256 one-shot (extract + expand). `salt`/`info` may be nil.
    func hkdfDerive(_ ikm: Data, salt: Data? = nil, info: Data? = nil, outLen: Int = 32) throws -> Data {
        try withBytes(ikm) { i, iLen in
            try withBytes(salt) { s, sLen in
                try withBytes(info) { f, fLen in
                    try buffer { cipherbird_hkdf_derive(i, iLen, s, sLen, f, fLen, outLen, &$0) }
                }
            }
        }
    }

    /// Committing AEAD encrypt: the ciphertext binds the exact key. `aad` may be nil.
    func committingEncrypt(_ plaintext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(plaintext) { p, pLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_committing_encrypt(p, pLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    /// Committing AEAD decrypt. Throws CIPHERBIRD_E_VERIFY if the key or aad
    /// mismatch or the commitment fails.
    func committingDecrypt(_ ciphertext: Data, key: Data, aad: Data? = nil) throws -> Data {
        try withBytes(ciphertext) { c, cLen in
            try withBytes(key) { k, kLen in
                try withBytes(aad) { a, aLen in
                    try buffer { cipherbird_committing_decrypt(c, cLen, k, kLen, a, aLen, &$0) }
                }
            }
        }
    }

    func hybridSigKeygen() -> KeyPairResult {
        keyPair { cipherbird_hybrid_sig_keygen(&$0) }
    }

    func hybridSigSign(_ msg: Data, secretKey: Data) throws -> Data {
        try withBytes(msg) { m, mLen in
            try withBytes(secretKey) { s, sLen in
                try buffer { cipherbird_hybrid_sig_sign(m, mLen, s, sLen, &$0) }
            }
        }
    }

    func hybridSigVerify(_ msg: Data, sig: Data, publicKey: Data) -> Bool {
        withBytes(msg) { m, mLen in
            withBytes(sig) { s, sLen in
                withBytes(publicKey) { p, pLen in
                    holds(cipherbird_hybrid_sig_verify(m, mLen, s, sLen, p, pLen))
                }
            }
        }
    }

    /// Deterministic BLS keygen from input key material (>= 32 bytes).
    func blsKeygenFromIkm(_ ikm: Data) -> KeyPairResult {
        withBytes(ikm) { i, iLen in keyPair { cipherbird_bls_keygen_from_ikm(i, iLen, &$0) } }
    }

    func secureEqual(_ a: Data, _ b: Data) -> Bool {
        withBytes(a) { x, xLen in
            withBytes(b) { y, yLen in holds(cipherbird_secure_equal(x, xLen, y, yLen)) }
        }
    }

    func ed25519KeygenFromSeed(_ seed: Data) -> KeyPairResult {
        withBytes(seed) { s, sLen in keyPair { cipherbird_ed25519_keygen_from_seed(s, sLen, &$0) } }
    }

    func stegoEmbed(_ coverPath: String, payload: Data, outputPath: String) throws {
        try withBytes(payload) { p, pLen in
            try checked(cipherbird_stego_embed(coverPath, p, pLen, outputPath))
        }
    }

    func stegoExtract(_ stegoPath: String) throws -> Data {
        try buffer { cipherbird_stego_extract(stegoPath, &$0) }
    }

    /// The largest payload the cover takes, or 0 if the engine cannot tell.
    func stegoCapacity(_ coverPath: String) -> Int {
        var capacity = 0
        if cipherbird_stego_capacity(coverPath, &capacity) != CIPHERBIRD_OK { return 0 }
        return capacity
    }
}
