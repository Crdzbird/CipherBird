/// CipherBird Swift console demo.
///
/// Checks the C ABI (v4) from Swift through a bridging header
/// (cipherbird_c.h). The SwiftUI app under ../Sources makes the same calls;
/// this is the fast command-line check. Build with the top-level Makefile
/// target `swift`:
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/main.swift \
///            -L build/release -lcipherbird_c -Xlinker -rpath -Xlinker build/release -o build/swift_demo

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

func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func b(_ s: String) -> [UInt8] { Array(s.utf8) }

/// The status of a call that is expected to fail, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}

func run() throws {
    try checked(cipherbird_init())
    print("CipherBird version: \(String(cString: cipherbird_version()))")
    let abiMajor = cipherbird_abi_version() >> 16
    precondition(abiMajor == 4, "expected ABI major 4, got \(abiMajor)")
    print("ABI major: \(abiMajor)")

    print("random(32):  \(hex(try buffer { cipherbird_random_bytes(32, &$0) }))")

    let msg = b("abc")
    let digest = try buffer { cipherbird_sha256(msg, msg.count, &$0) }
    print("sha256(abc): \(hex(digest))")

    let key = try buffer { cipherbird_random_bytes(32, &$0) }
    let vault = try handle { cipherbird_vault_create(key, key.count, 0, &$0) }
    defer { cipherbird_vault_free(vault) }
    let plaintext = b("hello from swift")
    var packet = CryptoPacket()
    try checked(cipherbird_vault_seal(vault, plaintext, plaintext.count, "ctx", &packet))
    defer { cipherbird_packet_free(&packet) }
    let opened = try buffer { cipherbird_vault_open(vault, &packet, "ctx", &$0) }
    print("vault roundtrip: \"\(String(decoding: opened, as: UTF8.self))\"")
    let wrongAad = failure { _ = try buffer { cipherbird_vault_open(vault, &packet, "wrong", &$0) } }
    precondition(wrongAad == CIPHERBIRD_E_VERIFY, "wrong AAD should fail with E_VERIFY, got \(wrongAad)")

    let factor = try buffer { cipherbird_random_bytes(32, &$0) }
    let kr = try handle { cipherbird_keyring_create(&$0) }
    defer { cipherbird_keyring_free(kr) }
    try checked(cipherbird_keyring_add_device_slot(kr, factor, factor.count))
    try checked(cipherbird_keyring_add_passphrase_slot(kr, "cross-device pass", 0))
    let blob = try buffer { cipherbird_keyring_serialise(kr, &$0) }
    let kr2 = try handle { cipherbird_keyring_deserialise(blob, blob.count, &$0) }
    defer { cipherbird_keyring_free(kr2) }
    let mDev = try buffer { cipherbird_keyring_unlock_with_device(kr2, factor, factor.count, &$0) }
    let mPass = try buffer { cipherbird_keyring_unlock_with_passphrase(kr2, "cross-device pass", &$0) }
    print("keyring slots: \(cipherbird_keyring_slot_count(kr)), device==passphrase: \(mDev == mPass)")

    let caKey = try buffer { cipherbird_random_bytes(32, &$0) }
    let caAad = b("ctx"), caMsg = b("commit me")
    let caCt = try buffer {
        cipherbird_committing_encrypt(caMsg, caMsg.count, caKey, caKey.count, caAad, caAad.count, &$0)
    }
    let caPt = try buffer {
        cipherbird_committing_decrypt(caCt, caCt.count, caKey, caKey.count, caAad, caAad.count, &$0)
    }
    let otherKey = try buffer { cipherbird_random_bytes(32, &$0) }
    let caBad = failure {
        _ = try buffer {
            cipherbird_committing_decrypt(caCt, caCt.count, otherKey, otherKey.count, caAad, caAad.count, &$0)
        }
    }
    print("committing AEAD: roundtrip=\"\(String(decoding: caPt, as: UTF8.self))\" reject-wrong-key=\(caBad == CIPHERBIRD_E_VERIFY)")

    let ikm = try buffer { cipherbird_random_bytes(32, &$0) }
    let salt = b("salt"), info = b("app")
    let prk = try buffer { cipherbird_hkdf_extract(salt, salt.count, ikm, ikm.count, &$0) }
    let okm = try buffer { cipherbird_hkdf_expand(prk, prk.count, info, info.count, 42, &$0) }
    let okm1 = try buffer {
        cipherbird_hkdf_derive(ikm, ikm.count, salt, salt.count, info, info.count, 42, &$0)
    }
    let macMsg = b("mac me")
    let mac256 = try buffer { cipherbird_hmac_sha256(macMsg, macMsg.count, ikm, ikm.count, &$0) }
    let macOk = try verified(cipherbird_hmac_sha256_verify(macMsg, macMsg.count, mac256, mac256.count, ikm, ikm.count))
    print("hkdf len=\(okm.count) consistent=\(okm == okm1), hmac256 verify=\(macOk)")

    let (hsPub, hsSec) = try keyPair { cipherbird_hybrid_sig_keygen(&$0) }
    let sMsg = b("sign me")
    let hsig = try buffer { cipherbird_hybrid_sig_sign(sMsg, sMsg.count, hsSec, hsSec.count, &$0) }
    let hsigOk = try verified(cipherbird_hybrid_sig_verify(sMsg, sMsg.count, hsig, hsig.count, hsPub, hsPub.count))
    var forged = hsig
    forged[0] ^= 0x01
    let forgedOk = try verified(cipherbird_hybrid_sig_verify(sMsg, sMsg.count, forged, forged.count, hsPub, hsPub.count))
    precondition(!forgedOk, "a corrupted signature must not verify")
    print("hybrid sig: len=\(hsig.count) verify=\(hsigOk) corrupted=\(forgedOk)")

    let blsIkm = try buffer { cipherbird_random_bytes(32, &$0) }
    let (d1Pub, _) = try keyPair { cipherbird_bls_keygen_from_ikm(blsIkm, blsIkm.count, &$0) }
    let (d2Pub, _) = try keyPair { cipherbird_bls_keygen_from_ikm(blsIkm, blsIkm.count, &$0) }
    print("bls keygen-from-ikm deterministic: \(d1Pub == d2Pub)")

    let shortKey = [UInt8](repeating: 7, count: 5)
    let wrongLength = failure {
        _ = try buffer { cipherbird_committing_encrypt(caMsg, caMsg.count, shortKey, shortKey.count, nil, 0, &$0) }
    }
    precondition(wrongLength == CIPHERBIRD_E_ARGUMENT, "a 5-byte key should be E_ARGUMENT, got \(wrongLength)")
    do {
        _ = try buffer { cipherbird_committing_encrypt(caMsg, caMsg.count, shortKey, shortKey.count, nil, 0, &$0) }
    } catch let e as CipherBirdError {
        print("wrong-length key: \(e)")
    }
}

do {
    try run()
    print("Swift demo OK")
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
