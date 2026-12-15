/// CipherBird Swift: Flagship / Fortress sealed messaging.
///
/// Two assurance tiers of one construction (encapsulate, then sign-then-encrypt
/// inside a key-committing cascade, recipient-bound, auth-first). A
/// self-contained messaging layer over the cipherbird_sealed_* C ABI (v4).
/// Build the smoke with the Makefile target `swift-sealed`.
import Foundation

/// A failed engine call: the CryptoStatus the C ABI returned (one of the
/// CIPHERBIRD_* constants), its constant name, and the message
/// cipherbird_last_error() gave right after the call on the same thread.
struct CipherBirdError: Error, CustomStringConvertible {
    let status: CryptoStatus
    let name: String
    let message: String

    init(_ status: CryptoStatus) {
        message = String(cString: cipherbird_last_error())
        name = String(cString: cipherbird_status_name(status))
        self.status = status
    }

    var description: String { "\(name): \(message)" }
}

/// Throws a CipherBirdError unless the status is CIPHERBIRD_OK.
func checked(_ status: CryptoStatus) throws {
    if status != CIPHERBIRD_OK { throw CipherBirdError(status) }
}

/// The result of a check function: true for CIPHERBIRD_OK, false for
/// CIPHERBIRD_E_VERIFY, and a thrown CipherBirdError for any other status.
func verified(_ status: CryptoStatus) throws -> Bool {
    if status == CIPHERBIRD_OK { return true }
    if status == CIPHERBIRD_E_VERIFY { return false }
    throw CipherBirdError(status)
}

/// Runs a call that writes a CryptoBuffer and returns its bytes, freeing the buffer.
func buffer(_ call: (inout CryptoBuffer) -> CryptoStatus) throws -> [UInt8] {
    var out = CryptoBuffer()
    try checked(call(&out))
    defer { cipherbird_buffer_free(&out) }
    return Array(UnsafeBufferPointer(start: out.data, count: out.len))
}

/// Runs a call that writes a CryptoKeyPair and returns (public, secret), freeing the pair.
func keyPair(_ call: (inout CryptoKeyPair) -> CryptoStatus) throws -> ([UInt8], [UInt8]) {
    var kp = CryptoKeyPair()
    try checked(call(&kp))
    defer { cipherbird_keypair_free(&kp) }
    return (Array(UnsafeBufferPointer(start: kp.public_key.data, count: kp.public_key.len)),
            Array(UnsafeBufferPointer(start: kp.secret_key.data, count: kp.secret_key.len)))
}

/// Runs a call that writes an opaque handle and returns it.
func handle(_ call: (inout OpaquePointer?) -> CryptoStatus) throws -> OpaquePointer {
    var out: OpaquePointer? = nil
    try checked(call(&out))
    return out!
}

/// Assurance tier. Flagship = X25519+sntrup761 / Ed25519+ML-DSA-65 (default).
/// Fortress = + ML-KEM-768 (triple KEM) + SLH-DSA (triple sig), maximum assurance.
enum SealedTier: Int32 { case flagship = 0, fortress = 1 }

private func withPtrs<R>(_ datas: [[UInt8]?],
                         _ body: ([(UnsafePointer<UInt8>?, Int)]) throws -> R) rethrows -> R {
    func rec(_ i: Int, _ acc: [(UnsafePointer<UInt8>?, Int)]) throws -> R {
        if i == datas.count { return try body(acc) }
        guard let d = datas[i] else { return try rec(i + 1, acc + [(nil, 0)]) }
        return try d.withUnsafeBufferPointer { try rec(i + 1, acc + [($0.baseAddress, d.count)]) }
    }
    return try rec(0, [])
}

/// Public metadata carried by a sealed envelope (no secrets).
struct SealedInfo {
    let version: UInt8
    /// 1 = Flagship, 2 = Fortress.
    let suite: UInt8
    let streaming: Bool
    /// BLAKE2b-128 of the recipient public key.
    let fingerprint: [UInt8]
    let kemCiphertextLen: Int
}

/// Keyless inspection and addressing.
enum Sealed {
    static func inspect(_ envelope: [UInt8]) throws -> SealedInfo {
        var info = CryptoSealedInfo()
        try checked(cipherbird_sealed_inspect(envelope, envelope.count, &info))
        let fp = withUnsafeBytes(of: info.fingerprint) { Array($0) }
        return SealedInfo(version: info.version, suite: info.suite,
                          streaming: info.streaming == 1, fingerprint: fp,
                          kemCiphertextLen: info.kem_ciphertext_len)
    }
    static func addressedTo(_ envelope: [UInt8], recipientPublic: [UInt8]) throws -> Bool {
        try verified(cipherbird_sealed_addressed_to(envelope, envelope.count,
                                                    recipientPublic, recipientPublic.count))
    }
}

/// A party's keypairs: recipient (KEM) for receiving, sender (signature) for
/// signing. The config/setup handle for the sealed-messaging API.
struct SealedIdentity {
    let tier: SealedTier
    let recipientPublic: [UInt8]
    let recipientSecret: [UInt8]
    let senderPublic: [UInt8]
    let senderSecret: [UInt8]

    static func generate(_ tier: SealedTier) throws -> SealedIdentity {
        let (rpub, rsec) = try keyPair { cipherbird_sealed_generate_recipient(tier.rawValue, &$0) }
        let (spub, ssec) = try keyPair { cipherbird_sealed_generate_sender(tier.rawValue, &$0) }
        return SealedIdentity(tier: tier, recipientPublic: rpub, recipientSecret: rsec,
                              senderPublic: spub, senderSecret: ssec)
    }

    func seal(_ plaintext: [UInt8], to recipientPublic: [UInt8],
              aad: [UInt8]? = nil, purpose: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, recipientPublic, senderSecret, aad, purpose]) { p in
            try buffer { cipherbird_sealed_seal(tier.rawValue, p[0].0, p[0].1,
                p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1, &$0) }
        }
    }

    func open(_ envelope: [UInt8], from senderPublic: [UInt8],
              aad: [UInt8]? = nil, purpose: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([envelope, recipientSecret, recipientPublic, senderPublic, aad, purpose]) { p in
            try buffer { cipherbird_sealed_open(tier.rawValue, p[0].0, p[0].1,
                p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1, p[5].0, p[5].1, &$0) }
        }
    }

    func streamSealer(to recipientPublic: [UInt8], purpose: [UInt8]? = nil) throws -> SealedStreamSealer {
        try SealedStreamSealer(tier: tier, recipientPublic: recipientPublic,
                               senderSecret: senderSecret, purpose: purpose)
    }
    func streamOpener(preamble: [UInt8], from senderPublic: [UInt8], purpose: [UInt8]? = nil) throws -> SealedStreamOpener {
        try SealedStreamOpener(tier: tier, preamble: preamble, recipientSecret: recipientSecret,
                               recipientPublic: recipientPublic, senderPublic: senderPublic, purpose: purpose)
    }
}

/// Encrypting stream: preamble() once, push() each chunk, finalize() for the last
/// chunk and signed trailer. Freed on deinit or close().
final class SealedStreamSealer {
    private var ptr: CryptoSealedSealer?
    init(tier: SealedTier, recipientPublic: [UInt8], senderSecret: [UInt8], purpose: [UInt8]?) throws {
        ptr = try withPtrs([recipientPublic, senderSecret, purpose]) { p in
            try handle { cipherbird_sealed_sealer_begin(tier.rawValue, p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    func preamble() throws -> [UInt8] { try buffer { cipherbird_sealed_sealer_preamble(ptr, &$0) } }
    func push(_ chunk: [UInt8]) throws -> [UInt8] {
        try buffer { cipherbird_sealed_sealer_push(ptr, chunk, chunk.count, &$0) }
    }
    func finalize(_ last: [UInt8]? = nil) throws -> (ciphertext: [UInt8], trailer: [UInt8]) {
        var trailer = CryptoBuffer()
        defer { cipherbird_buffer_free(&trailer) }
        let ct = try withPtrs([last]) { p in
            try buffer { cipherbird_sealed_sealer_finalize(ptr, p[0].0, p[0].1, &trailer, &$0) }
        }
        return (ct, Array(UnsafeBufferPointer(start: trailer.data, count: trailer.len)))
    }
    func close() { if let h = ptr { cipherbird_sealed_sealer_free(h); ptr = nil } }
    deinit { close() }
}

/// Decrypting stream: pull() each chunk (isFinal on the last), then finalize()
/// to verify the sender signature over the whole stream.
final class SealedStreamOpener {
    private var ptr: CryptoSealedOpener?
    init(tier: SealedTier, preamble: [UInt8], recipientSecret: [UInt8],
         recipientPublic: [UInt8], senderPublic: [UInt8], purpose: [UInt8]?) throws {
        ptr = try withPtrs([preamble, recipientSecret, recipientPublic, senderPublic, purpose]) { p in
            try handle { cipherbird_sealed_opener_begin(tier.rawValue, p[0].0, p[0].1, p[1].0, p[1].1,
                p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1, &$0) }
        }
    }
    func pull(_ ct: [UInt8]) throws -> (plaintext: [UInt8], isFinal: Bool) {
        var isFinal: Int32 = 0
        let pt = try buffer { cipherbird_sealed_opener_pull(ptr, ct, ct.count, &isFinal, &$0) }
        return (pt, isFinal == 1)
    }
    func finalize(_ trailer: [UInt8]) throws {
        _ = try buffer { cipherbird_sealed_opener_finalize(ptr, trailer, trailer.count, &$0) }
    }
    func close() { if let h = ptr { cipherbird_sealed_opener_free(h); ptr = nil } }
    deinit { close() }
}

var pass = 0, fail = 0
func ck(_ n: String, _ ok: Bool) { print("  \(ok ? "ok  " : "FAIL") \(n)"); ok ? (pass += 1) : (fail += 1) }

/// The status a throwing step failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}

func run() throws {
    try checked(cipherbird_init())
    print("CipherBird \(String(cString: cipherbird_version())) - Flagship/Fortress (Swift)")
    ck("ABI major is 4", cipherbird_abi_version() >> 16 == 4)
    for (tier, name) in [(SealedTier.flagship, "Flagship"), (SealedTier.fortress, "Fortress")] {
        do {
            let alice = try SealedIdentity.generate(tier)
            let bob = try SealedIdentity.generate(tier)
            let aad = Array("ctx".utf8), purpose = Array("note".utf8)
            let env = try bob.seal(Array("meet at dawn".utf8), to: alice.recipientPublic, aad: aad, purpose: purpose)
            let out = try alice.open(env, from: bob.senderPublic, aad: aad, purpose: purpose)
            ck("\(name) roundtrip", out == Array("meet at dawn".utf8))
            let mal = try SealedIdentity.generate(tier)
            let wrongSigner = failure { _ = try alice.open(env, from: mal.senderPublic, aad: aad, purpose: purpose) }
            ck("\(name) wrong-signer rejected (\(String(cString: cipherbird_status_name(wrongSigner))))",
               wrongSigner == CIPHERBIRD_E_VERIFY)
            var tampered = env
            tampered[tampered.count - 1] ^= 1
            let tamper = failure { _ = try alice.open(tampered, from: bob.senderPublic, aad: aad, purpose: purpose) }
            ck("\(name) tampered envelope is E_VERIFY", tamper == CIPHERBIRD_E_VERIFY)
            let info = try Sealed.inspect(env)
            ck("\(name) inspect", info.suite == (tier == .fortress ? 2 : 1) && !info.streaming)
            ck("\(name) addressed_to", try Sealed.addressedTo(env, recipientPublic: alice.recipientPublic)
                && !(try Sealed.addressedTo(env, recipientPublic: mal.recipientPublic)))
            let se = try bob.streamSealer(to: alice.recipientPublic, purpose: purpose)
            let pre = try se.preamble()
            let c0 = try se.push(Array("hello ".utf8))
            let (cf, trailer) = try se.finalize(Array("world".utf8))
            let op = try alice.streamOpener(preamble: pre, from: bob.senderPublic, purpose: purpose)
            let (p0, fin0) = try op.pull(c0)
            let (p1, fin1) = try op.pull(cf)
            try op.finalize(trailer)
            ck("\(name) streaming", p0 + p1 == Array("hello world".utf8) && !fin0 && fin1)
        } catch { fail += 1; print("  FAIL \(name) threw: \(error)") }
    }
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("\n\(pass) passed, \(fail) failed - sealed \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
