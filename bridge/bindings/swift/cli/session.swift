/// CipherBird Swift: Session, a post-quantum forward-secret ratchet (hybrid
/// KEM Double Ratchet). A live channel with forward secrecy and
/// post-compromise security, all post-quantum, over the C ABI (v4). Build the
/// smoke with the Makefile target `swift-session`.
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

private func withPtrs<R>(_ datas: [[UInt8]?], _ body: ([(UnsafePointer<UInt8>?, Int)]) throws -> R) rethrows -> R {
    func rec(_ i: Int, _ acc: [(UnsafePointer<UInt8>?, Int)]) throws -> R {
        if i == datas.count { return try body(acc) }
        guard let d = datas[i] else { return try rec(i + 1, acc + [(nil, 0)]) }
        return try d.withUnsafeBufferPointer { try rec(i + 1, acc + [($0.baseAddress, d.count)]) }
    }
    return try rec(0, [])
}

/// A post-quantum forward-secret ratchet channel. Stateful; freed on deinit.
final class Session {
    private var ptr: CryptoSession?
    private init(_ h: CryptoSession) { ptr = h }
    deinit { close() }

    /// Responder: generate a prekey (hybrid-KEM keypair). Publish `publicKey`.
    static func generatePrekey() throws -> (publicKey: [UInt8], secretKey: [UInt8]) {
        try keyPair { cipherbird_session_generate_prekey(&$0) }
    }

    /// Initiator: start a session to the responder's prekey public key.
    static func initiate(_ prekeyPublic: [UInt8]) throws -> Session {
        Session(try handle { cipherbird_session_initiate(prekeyPublic, prekeyPublic.count, &$0) })
    }

    /// The handshake message to send to the responder (accept).
    func handshake() throws -> [UInt8] { try buffer { cipherbird_session_handshake(ptr, &$0) } }

    /// Responder: accept a handshake with your prekey (public and secret).
    static func accept(handshake: [UInt8], prekeyPublic: [UInt8], prekeySecret: [UInt8]) throws -> Session {
        Session(try handle {
            cipherbird_session_accept(handshake, handshake.count, prekeyPublic, prekeyPublic.count,
                                      prekeySecret, prekeySecret.count, &$0)
        })
    }

    func encrypt(_ plaintext: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, aad]) { p in
            try buffer { cipherbird_session_encrypt(ptr, p[0].0, p[0].1, p[1].0, p[1].1, &$0) }
        }
    }
    func decrypt(_ message: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([message, aad]) { p in
            try buffer { cipherbird_session_decrypt(ptr, p[0].0, p[0].1, p[1].0, p[1].1, &$0) }
        }
    }
    func close() { if let h = ptr { cipherbird_session_free(h); ptr = nil } }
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
    print("CipherBird \(String(cString: cipherbird_version())) - Session ratchet (Swift)")
    do {
        let pre = try Session.generatePrekey()
        let alice = try Session.initiate(pre.publicKey)
        let hs = try alice.handshake()
        let bob = try Session.accept(handshake: hs, prekeyPublic: pre.publicKey, prekeySecret: pre.secretKey)

        let o0 = try bob.decrypt(try alice.encrypt(Array("hello bob".utf8)))
        ck("A to B round-trip", o0 == Array("hello bob".utf8))
        let o1 = try alice.decrypt(try bob.encrypt(Array("hi alice".utf8)))
        ck("B to A round-trip (ratchet turn)", o1 == Array("hi alice".utf8))

        let m2 = try alice.encrypt(Array("secret".utf8))
        var bad = m2
        bad[bad.count - 1] ^= 1
        let tampered = failure { _ = try bob.decrypt(bad) }
        ck("tampered message rejected with E_VERIFY", tampered == CIPHERBIRD_E_VERIFY)
        let o2 = try bob.decrypt(m2)
        ck("transactional: real message still opens", o2 == Array("secret".utf8))
        let shortKey = failure { _ = try Session.initiate([1, 2, 3]) }
        ck("short prekey is E_ARGUMENT or E_FORMAT (\(String(cString: cipherbird_status_name(shortKey))))",
           shortKey == CIPHERBIRD_E_ARGUMENT || shortKey == CIPHERBIRD_E_FORMAT)
    } catch { fail += 1; print("  FAIL threw: \(error)") }
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("\n\(pass) passed, \(fail) failed - session \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
