/// CipherBird Swift Suite: one-call advanced combinations.
///
/// A reusable Swift facade over the cipherbird_suite_* C ABI (v4). Drop this
/// file into a target that imports the CipherBird bridging header (or the
/// CipherBirdC module) and call for example `Suite.sealSignedPq(...)`. Every
/// failure throws a CipherBirdError carrying the engine status. Build the
/// smoke at the bottom with the Makefile target `swift-suite`:
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/suite.swift \
///            -L build/release -lcipherbird_c -Xlinker -rpath -Xlinker build/release -o build/swift_suite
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

/// The error Suite throws: a CipherBirdError with the engine status.
typealias SuiteError = CipherBirdError

/// One-call advanced combinations. Every seal is authenticated and fails closed;
/// the post-quantum envelopes carry the KEM ciphertext, so a recipient needs only
/// their long-term secret key.
enum Suite {
    /// Pins a list of byte buffers and exposes (pointer, count) pairs for a C call.
    private static func withPtrs<R>(_ datas: [[UInt8]?],
                                    _ body: ([(UnsafePointer<UInt8>?, Int)]) throws -> R) rethrows -> R {
        func rec(_ i: Int, _ acc: [(UnsafePointer<UInt8>?, Int)]) throws -> R {
            if i == datas.count { return try body(acc) }
            guard let d = datas[i] else { return try rec(i + 1, acc + [(nil, 0)]) }
            return try d.withUnsafeBufferPointer { try rec(i + 1, acc + [($0.baseAddress, d.count)]) }
        }
        return try rec(0, [])
    }

    /// 1. Post-quantum message
    static func sealPq(_ plaintext: [UInt8], recipientKemPublic: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, recipientKemPublic, aad]) { p in
            try buffer { cipherbird_suite_seal_pq(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    /// Like sealPq but with the X25519+sntrup761 hybrid KEM; openPq auto-detects.
    static func sealPqSntrup(_ plaintext: [UInt8], recipientKemPublic: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, recipientKemPublic, aad]) { p in
            try buffer { cipherbird_suite_seal_pq_sntrup(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    static func openPq(_ envelope: [UInt8], recipientKemSecret: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([envelope, recipientKemSecret, aad]) { p in
            try buffer { cipherbird_suite_open_pq(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }

    /// 2. Signed + PQ (flagship)
    static func sealSignedPq(_ plaintext: [UInt8], recipientKemPublic: [UInt8],
                             signerSigSecret: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, recipientKemPublic, signerSigSecret, aad]) { p in
            try buffer { cipherbird_suite_seal_signed_pq(p[0].0, p[0].1, p[1].0, p[1].1,
                                                       p[2].0, p[2].1, p[3].0, p[3].1, &$0) }
        }
    }
    static func sealSignedPqSntrup(_ plaintext: [UInt8], recipientKemPublic: [UInt8],
                                   signerSigSecret: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, recipientKemPublic, signerSigSecret, aad]) { p in
            try buffer { cipherbird_suite_seal_signed_pq_sntrup(p[0].0, p[0].1, p[1].0, p[1].1,
                                                              p[2].0, p[2].1, p[3].0, p[3].1, &$0) }
        }
    }
    static func openSignedPq(_ envelope: [UInt8], recipientKemSecret: [UInt8],
                             signerSigPublic: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([envelope, recipientKemSecret, signerSigPublic, aad]) { p in
            try buffer { cipherbird_suite_open_signed_pq(p[0].0, p[0].1, p[1].0, p[1].1,
                                                       p[2].0, p[2].1, p[3].0, p[3].1, &$0) }
        }
    }

    /// 3. File-as-key
    static func sealWithFile(_ plaintext: [UInt8], path: String, aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, aad]) { p in
            try buffer { cipherbird_suite_seal_with_file(p[0].0, p[0].1, path, p[1].0, p[1].1, &$0) }
        }
    }
    static func openWithFile(_ envelope: [UInt8], path: String, aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([envelope, aad]) { p in
            try buffer { cipherbird_suite_open_with_file(p[0].0, p[0].1, path, p[1].0, p[1].1, &$0) }
        }
    }

    /// 4. Keyring-guarded (kr is a cipherbird_keyring_create() handle)
    static func sealWithKeyringDevice(_ plaintext: [UInt8], keyring: CryptoKeyringHandle?,
                                      factorKey: [UInt8], aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([plaintext, factorKey, aad]) { p in
            try buffer { cipherbird_suite_seal_with_keyring_device(p[0].0, p[0].1, keyring,
                                                                 p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    static func openWithKeyringPassphrase(_ envelope: [UInt8], keyring: CryptoKeyringHandle?,
                                          passphrase: String, aad: [UInt8]? = nil) throws -> [UInt8] {
        try withPtrs([envelope, aad]) { p in
            try buffer { cipherbird_suite_open_with_keyring_passphrase(p[0].0, p[0].1, keyring,
                                                                     passphrase, p[1].0, p[1].1, &$0) }
        }
    }

    /// 5. Threshold (k-of-n)
    static func sealThreshold(_ plaintext: [UInt8], n: Int, k: Int,
                              aad: [UInt8]? = nil) throws -> (envelope: [UInt8], shares: [[UInt8]]) {
        try withPtrs([plaintext, aad]) { p in
            var shares = CryptoBuffer()
            defer { cipherbird_buffer_free(&shares) }
            let env = try buffer {
                cipherbird_suite_seal_threshold(p[0].0, p[0].1, UInt8(n), UInt8(k), p[1].0, p[1].1, &shares, &$0)
            }
            return (env, splitShareRecords(Array(UnsafeBufferPointer(start: shares.data, count: shares.len))))
        }
    }
    static func openThreshold(_ envelope: [UInt8], shares: [[UInt8]], aad: [UInt8]? = nil) throws -> [UInt8] {
        let blob = shares.flatMap { $0 }
        return try withPtrs([envelope, blob, aad]) { p in
            try buffer { cipherbird_suite_open_threshold(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, &$0) }
        }
    }
    /// Parse [index(1)|ylen(4 LE)|y] records into individual share records.
    static func splitShareRecords(_ blob: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = [], off = 0
        while off + 5 <= blob.count {
            let yl = Int(blob[off + 1]) | Int(blob[off + 2]) << 8 | Int(blob[off + 3]) << 16 | Int(blob[off + 4]) << 24
            let end = off + 5 + yl
            if end > blob.count { break }
            out.append(Array(blob[off..<end])); off = end
        }
        return out
    }

    /// 6. EVM address
    static func evmAddress(_ secp256k1PublicKey: [UInt8]) throws -> [UInt8] {
        try withPtrs([secp256k1PublicKey]) { p in
            try buffer { cipherbird_suite_evm_address(p[0].0, p[0].1, &$0) }
        }
    }
}

guard (try? checked(cipherbird_init())) != nil else {
    FileHandle.standardError.write(Data("error: init failed\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())) - Suite (Swift)")
var pass = 0, fail = 0
func ck(_ n: String, _ ok: Bool) { print("  \(ok ? "ok  " : "FAIL") \(n)"); ok ? (pass += 1) : (fail += 1) }

/// The status a call failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}
let aad = Array("suite/v1".utf8)

do {
    ck("ABI major is 4", cipherbird_abi_version() >> 16 == 4)
    let (kpub, ksec) = try keyPair { cipherbird_hybrid_kem_keygen(&$0) }
    let (spub, ssec) = try keyPair { cipherbird_hybrid_sig_keygen(&$0) }

    let pt = Array("transfer 100 to acct #42".utf8)
    let env = try Suite.sealSignedPq(pt, recipientKemPublic: kpub, signerSigSecret: ssec, aad: aad)
    let out = try Suite.openSignedPq(env, recipientKemSecret: ksec, signerSigPublic: spub, aad: aad)
    ck("signed_pq roundtrip", out == pt)

    let (ipub, _) = try keyPair { cipherbird_hybrid_sig_keygen(&$0) }
    let wrongSigner = failure { _ = try Suite.openSignedPq(env, recipientKemSecret: ksec, signerSigPublic: ipub, aad: aad) }
    ck("signed_pq rejects wrong signer with CIPHERBIRD_E_VERIFY", wrongSigner == CIPHERBIRD_E_VERIFY)

    let shortKey = [UInt8](repeating: 1, count: 7)
    let badKey = failure { _ = try Suite.sealPq(pt, recipientKemPublic: shortKey, aad: aad) }
    ck("sealPq with a 7-byte public key raises CIPHERBIRD_E_ARGUMENT", badKey == CIPHERBIRD_E_ARGUMENT)

    let (tenv, shares) = try Suite.sealThreshold(Array("board resolution".utf8), n: 5, k: 3, aad: aad)
    let quorum = [shares[0], shares[2], shares[4]]
    let opened = try Suite.openThreshold(tenv, shares: quorum, aad: aad)
    ck("threshold 3-of-5 (\(shares.count) shares)", opened == Array("board resolution".utf8))

    let below = failure { _ = try Suite.openThreshold(tenv, shares: [shares[0], shares[1]], aad: aad) }
    ck("threshold below quorum fails", below != CIPHERBIRD_OK)

    let (wpub, _) = try keyPair { cipherbird_secp256k1_keygen(&$0) }
    let addr = try Suite.evmAddress(wpub)
    ck("evm_address 20 bytes", addr.count == 20)
} catch { fail += 1; print("  FAIL threw: \(error)") }

print("\n\(pass) passed, \(fail) failed - suite \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
