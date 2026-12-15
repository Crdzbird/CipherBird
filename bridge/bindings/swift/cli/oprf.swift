/// CipherBird Swift: OPRF (RFC 9497, ristretto255-SHA-512, base mode). A
/// two-party PRF: the client blinds its input, the server evaluates under its
/// key without seeing it, the client unblinds to the PRF output. Build the
/// smoke with the Makefile target `swift-oprf`.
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

/// OPRF (RFC 9497). Stateless.
enum Oprf {
    struct BlindResult { let blind: [UInt8]; let blindedElement: [UInt8] }

    static func deriveKeyPair(seed: [UInt8], info: [UInt8]? = nil) throws -> (publicKey: [UInt8], secretKey: [UInt8]) {
        try withPtrs([seed, info]) { p in
            try keyPair { cipherbird_oprf_derive_keypair(p[0].0, p[0].1, p[1].0, p[1].1, &$0) }
        }
    }

    private static func blindOut(_ call: (inout CryptoOprfBlind) -> CryptoStatus) throws -> BlindResult {
        var c = CryptoOprfBlind()
        try checked(call(&c))
        defer { cipherbird_oprf_blind_free(&c) }
        return BlindResult(blind: Array(UnsafeBufferPointer(start: c.blind.data, count: c.blind.len)),
                           blindedElement: Array(UnsafeBufferPointer(start: c.blinded_element.data,
                                                                     count: c.blinded_element.len)))
    }

    static func blind(_ input: [UInt8]) throws -> BlindResult {
        try blindOut { cipherbird_oprf_blind(input, input.count, &$0) }
    }
    static func blindWithScalar(_ input: [UInt8], _ blind: [UInt8]) throws -> BlindResult {
        try blindOut { cipherbird_oprf_blind_with_scalar(input, input.count, blind, blind.count, &$0) }
    }
    static func blindEvaluate(sk: [UInt8], blindedElement: [UInt8]) throws -> [UInt8] {
        try withPtrs([sk, blindedElement]) { p in try buffer { cipherbird_oprf_blind_evaluate(p[0].0, p[0].1, p[1].0, p[1].1, &$0) } }
    }
    static func finalize(input: [UInt8], blind: [UInt8], evaluatedElement: [UInt8]) throws -> [UInt8] {
        try withPtrs([input, blind, evaluatedElement]) { p in
            try buffer { cipherbird_oprf_finalize(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    static func evaluate(sk: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try withPtrs([sk, input]) { p in try buffer { cipherbird_oprf_evaluate(p[0].0, p[0].1, p[1].0, p[1].1, &$0) } }
    }
}

func hexToBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); out.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return out
}

do { try checked(cipherbird_init()) } catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())) - OPRF (RFC 9497) (Swift)")
var pass = 0, fail = 0
func ck(_ n: String, _ ok: Bool) { print("  \(ok ? "ok  " : "FAIL") \(n)"); ok ? (pass += 1) : (fail += 1) }

/// The status a throwing step failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}


do {
    let seed = hexToBytes("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3")
    let info = hexToBytes("74657374206b6579")
    let kp = try Oprf.deriveKeyPair(seed: seed, info: info)
    ck("derive key", kp.secretKey == hexToBytes("5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e"))

    let input = hexToBytes("00")
    let blind = hexToBytes("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706")
    let b = try Oprf.blindWithScalar(input, blind)
    ck("blinded element", b.blindedElement == hexToBytes("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c"))
    let ev = try Oprf.blindEvaluate(sk: kp.secretKey, blindedElement: b.blindedElement)
    ck("evaluation element", ev == hexToBytes("7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e"))
    let out = try Oprf.finalize(input: input, blind: blind, evaluatedElement: ev)
    let want = hexToBytes("527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6")
    ck("finalize output", out == want)
    ck("server evaluate matches", try Oprf.evaluate(sk: kp.secretKey, input: input) == want)

    let b2 = try Oprf.blind(input)
    let out2 = try Oprf.finalize(input: input, blind: b2.blind,
        evaluatedElement: try Oprf.blindEvaluate(sk: kp.secretKey, blindedElement: b2.blindedElement))
    ck("random blind consistent", out2 == want && b2.blindedElement != b.blindedElement)
    let shortKey = failure { _ = try Oprf.blindEvaluate(sk: [1, 2, 3], blindedElement: b.blindedElement) }
    ck("short server key is rejected (\(String(cString: cipherbird_status_name(shortKey))))",
       shortKey == CIPHERBIRD_E_ARGUMENT || shortKey == CIPHERBIRD_E_FORMAT)
} catch { fail += 1; print("  FAIL threw: \(error)") }

print("\n\(pass) passed, \(fail) failed - OPRF \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
