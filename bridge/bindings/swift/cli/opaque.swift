/// CipherBird Swift: OPAQUE aPAKE (OPAQUE-3DH, ristretto255-SHA-512). Client
/// and server agree on a session key from a password that never leaves the
/// client and is never stored server-side. Uses the C ABI (v4). Build the
/// smoke with the Makefile target `swift-opaque`.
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

private func bytes(_ b: CryptoBuffer) -> [UInt8] {
    guard let d = b.data else { return [] }
    return Array(UnsafeBufferPointer(start: d, count: b.len))
}
private func withPtrs<R>(_ datas: [[UInt8]?], _ body: ([(UnsafePointer<UInt8>?, Int)]) throws -> R) rethrows -> R {
    func rec(_ i: Int, _ acc: [(UnsafePointer<UInt8>?, Int)]) throws -> R {
        if i == datas.count { return try body(acc) }
        guard let d = datas[i] else { return try rec(i + 1, acc + [(nil, 0)]) }
        return try d.withUnsafeBufferPointer { try rec(i + 1, acc + [($0.baseAddress, d.count)]) }
    }
    return try rec(0, [])
}

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH). Stateless; state blobs are
/// returned to and passed back by the caller.
enum Opaque {
    struct RegRequest { let blind: [UInt8]; let request: [UInt8] }
    struct Record { let record: [UInt8]; let exportKey: [UInt8] }
    struct Ke1 { let ke1: [UInt8]; let clientState: [UInt8] }
    struct Ke2 { let ke2: [UInt8]; let serverState: [UInt8] }
    struct Ke3 { let ke3: [UInt8]; let sessionKey: [UInt8]; let exportKey: [UInt8] }

    static func registrationRequest(_ password: [UInt8]) throws -> RegRequest {
        var c = CryptoOprfBlind()
        try checked(cipherbird_opaque_registration_request(password, password.count, &c))
        defer { cipherbird_oprf_blind_free(&c) }
        return RegRequest(blind: bytes(c.blind), request: bytes(c.blinded_element))
    }

    static func registrationResponse(request: [UInt8], serverPublicKey: [UInt8],
                                     credentialIdentifier: [UInt8], oprfSeed: [UInt8]) throws -> [UInt8] {
        try withPtrs([request, serverPublicKey, credentialIdentifier, oprfSeed]) { p in
            try buffer { cipherbird_opaque_registration_response(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, &$0) }
        }
    }

    static func finalizeRequest(password: [UInt8], blind: [UInt8], response: [UInt8],
                                serverIdentity: [UInt8]? = nil, clientIdentity: [UInt8]? = nil) throws -> Record {
        var r = CryptoOpaqueRecord()
        try withPtrs([password, blind, response, serverIdentity, clientIdentity]) { p in
            try checked(cipherbird_opaque_finalize_request(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1, &r))
        }
        defer { cipherbird_opaque_record_free(&r) }
        return Record(record: bytes(r.record), exportKey: bytes(r.export_key))
    }

    static func clientInit(_ password: [UInt8]) throws -> Ke1 {
        var r = CryptoOpaqueKe1()
        try withPtrs([password]) { p in
            try checked(cipherbird_opaque_client_init(p[0].0, p[0].1, &r))
        }
        defer { cipherbird_opaque_ke1_free(&r) }
        return Ke1(ke1: bytes(r.ke1), clientState: bytes(r.client_state))
    }

    static func serverRespond(context: [UInt8], serverPrivateKey: [UInt8], serverPublicKey: [UInt8],
                              record: [UInt8], credentialIdentifier: [UInt8], oprfSeed: [UInt8], ke1: [UInt8],
                              serverIdentity: [UInt8]? = nil, clientIdentity: [UInt8]? = nil) throws -> Ke2 {
        var r = CryptoOpaqueKe2()
        try withPtrs([context, serverPrivateKey, serverPublicKey, record, credentialIdentifier, oprfSeed, ke1, serverIdentity, clientIdentity]) { p in
            try checked(cipherbird_opaque_server_respond(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1,
                p[4].0, p[4].1, p[5].0, p[5].1, p[6].0, p[6].1, p[7].0, p[7].1, p[8].0, p[8].1, &r))
        }
        defer { cipherbird_opaque_ke2_free(&r) }
        return Ke2(ke2: bytes(r.ke2), serverState: bytes(r.server_state))
    }

    /// Authenticates the server; throws on a wrong password / server auth failure.
    static func clientFinish(clientState: [UInt8], ke2: [UInt8], context: [UInt8],
                             serverIdentity: [UInt8]? = nil, clientIdentity: [UInt8]? = nil) throws -> Ke3 {
        var r = CryptoOpaqueKe3()
        try withPtrs([clientState, ke2, context, serverIdentity, clientIdentity]) { p in
            try checked(cipherbird_opaque_client_finish(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1, &r))
        }
        defer { cipherbird_opaque_ke3_free(&r) }
        return Ke3(ke3: bytes(r.ke3), sessionKey: bytes(r.session_key), exportKey: bytes(r.export_key))
    }

    static func serverFinish(serverState: [UInt8], ke3: [UInt8]) throws -> [UInt8] {
        try withPtrs([serverState, ke3]) { p in try buffer { cipherbird_opaque_server_finish(p[0].0, p[0].1, p[1].0, p[1].1, &$0) } }
    }
}

do { try checked(cipherbird_init()) } catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())) - OPAQUE aPAKE (Swift)")
var pass = 0, fail = 0
func ck(_ n: String, _ ok: Bool) { print("  \(ok ? "ok  " : "FAIL") \(n)"); ok ? (pass += 1) : (fail += 1) }

/// The status a throwing step failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}


func rand(_ n: Int) -> [UInt8] { var b = [UInt8](repeating: 0, count: n); _ = SecRandomCopyBytes(kSecRandomDefault, n, &b); return b }

do {
    let password = Array("hunter2".utf8)
    let oprfSeed = rand(64)
    let seed = rand(32)
    let (serverPub, serverPriv) = try keyPair { cipherbird_oprf_derive_keypair(seed, seed.count, nil, 0, &$0) }
    let credID = Array("id".utf8), ctx = Array("app".utf8)

    let rr = try Opaque.registrationRequest(password)
    let resp = try Opaque.registrationResponse(request: rr.request, serverPublicKey: serverPub, credentialIdentifier: credID, oprfSeed: oprfSeed)
    let rec = try Opaque.finalizeRequest(password: password, blind: rr.blind, response: resp)
    ck("registration record/export", rec.record.count == 192 && rec.exportKey.count == 64)

    let ke1 = try Opaque.clientInit(password)
    let ke2 = try Opaque.serverRespond(context: ctx, serverPrivateKey: serverPriv, serverPublicKey: serverPub, record: rec.record, credentialIdentifier: credID, oprfSeed: oprfSeed, ke1: ke1.ke1)
    let ke3 = try Opaque.clientFinish(clientState: ke1.clientState, ke2: ke2.ke2, context: ctx)
    let sk = try Opaque.serverFinish(serverState: ke2.serverState, ke3: ke3.ke3)
    ck("session keys match", sk == ke3.sessionKey)
    ck("export key matches registration", ke3.exportKey == rec.exportKey)

    let ke1b = try Opaque.clientInit(Array("wrongpw".utf8))
    let ke2b = try Opaque.serverRespond(context: ctx, serverPrivateKey: serverPriv, serverPublicKey: serverPub, record: rec.record, credentialIdentifier: credID, oprfSeed: oprfSeed, ke1: ke1b.ke1)
    let wrongPassword = failure { _ = try Opaque.clientFinish(clientState: ke1b.clientState, ke2: ke2b.ke2, context: ctx) }
    ck("wrong password rejected with E_VERIFY", wrongPassword == CIPHERBIRD_E_VERIFY)
} catch { fail += 1; print("  FAIL threw: \(error)") }

print("\n\(pass) passed, \(fail) failed - OPAQUE \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
