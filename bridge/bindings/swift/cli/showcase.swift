/// CipherBird Swift: a showcase of every capability family through the C ABI (v4).
///
/// Build and run:
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/showcase.swift \
///            -L build/release -lcipherbird_c -Xlinker -rpath -Xlinker build/release -o build/swift_showcase
///     ./build/swift_showcase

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
func head(_ b: [UInt8], _ n: Int = 8) -> String { hex(Array(b.prefix(n))) + "..." }

var failures = 0
func check(_ label: String, _ ok: Bool) {
    print("  \(ok ? "ok  " : "FAIL") \(label)")
    if !ok { failures += 1 }
}

/// Runs one section; a CipherBirdError inside it counts as a failure.
func section(_ title: String, _ body: () throws -> Void) {
    print(title)
    do { try body() } catch {
        print("  FAIL \(title): \(error)")
        failures += 1
    }
}

/// The status a call failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}

/// Runs a KEM encapsulation and returns (shared secret, ciphertext), freeing the result.
func encaps(_ call: (inout CryptoKemEncapsResult) -> CryptoStatus) throws -> ([UInt8], [UInt8]) {
    var r = CryptoKemEncapsResult()
    try checked(call(&r))
    defer { cipherbird_kem_encaps_free(&r) }
    return (Array(UnsafeBufferPointer(start: r.shared_secret.data, count: r.shared_secret.len)),
            Array(UnsafeBufferPointer(start: r.ciphertext.data, count: r.ciphertext.len)))
}

func bytes(_ b: CryptoBuffer) -> [UInt8] { Array(UnsafeBufferPointer(start: b.data, count: b.len)) }

do {
    try checked(cipherbird_init())
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())) - Swift full showcase\n")
let abc: [UInt8] = Array("abc".utf8)
let pt: [UInt8] = Array("secret payload".utf8)

section("ABI") {
    check("ABI major is 4", cipherbird_abi_version() >> 16 == 4)
    let shortKey = [UInt8](repeating: 1, count: 16)
    let s = failure { _ = try buffer { cipherbird_xchacha20_encrypt(pt, pt.count, shortKey, shortKey.count, nil, 0, &$0) } }
    check("16-byte XChaCha20 key raises CIPHERBIRD_E_ARGUMENT", s == CIPHERBIRD_E_ARGUMENT)
}

section("\nHASHING") {
    let sha = try buffer { cipherbird_sha256(abc, abc.count, &$0) }
    check("SHA-256(abc) KAT", hex(sha) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    print("    SHA-512   \(head(try buffer { cipherbird_sha512(abc, abc.count, &$0) }))")
    print("    BLAKE2b   \(head(try buffer { cipherbird_blake2b(abc, abc.count, nil, 0, &$0) }))")
    print("    BLAKE3    \(head(try buffer { cipherbird_blake3(abc, abc.count, 32, &$0) }))")
    let mkey = try buffer { cipherbird_sym_keygen(&$0) }
    let mac = try buffer { cipherbird_hmac_sha256(abc, abc.count, mkey, mkey.count, &$0) }
    check("HMAC-SHA256 verify",
          try verified(cipherbird_hmac_sha256_verify(abc, abc.count, mac, mac.count, mkey, mkey.count)))
    var badMac = mac
    badMac[0] ^= 1
    check("HMAC-SHA256 rejects a corrupted tag",
          !(try verified(cipherbird_hmac_sha256_verify(abc, abc.count, badMac, badMac.count, mkey, mkey.count))))
    let ikm = try buffer { cipherbird_random_bytes(32, &$0) }
    let okm = try buffer { cipherbird_hkdf_derive(ikm, ikm.count, nil, 0, nil, 0, 32, &$0) }
    check("HKDF-SHA256 derive (32B)", okm.count == 32)
    let phc = try buffer { cipherbird_argon2id_hash_str("hunter2", 2, 67108864, &$0) }
    let phcStr = String(decoding: phc, as: UTF8.self)
    check("Argon2id PHC verify", try verified(cipherbird_argon2id_verify_str("hunter2", phcStr)))
}

section("\nSYMMETRIC") {
    let symKey = try buffer { cipherbird_sym_keygen(&$0) }
    let xct = try buffer { cipherbird_xchacha20_encrypt(pt, pt.count, symKey, symKey.count, nil, 0, &$0) }
    let xpt = try buffer { cipherbird_xchacha20_decrypt(xct, xct.count, symKey, symKey.count, nil, 0, &$0) }
    check("XChaCha20-Poly1305 round-trip", xpt == pt)
    var tampered = xct
    tampered[tampered.count - 1] ^= 1
    let s = failure { _ = try buffer { cipherbird_xchacha20_decrypt(tampered, tampered.count, symKey, symKey.count, nil, 0, &$0) } }
    check("tampered XChaCha20 ciphertext raises CIPHERBIRD_E_VERIFY", s == CIPHERBIRD_E_VERIFY)
    if cipherbird_aes256gcm_available() == 1 {
        let act = try buffer { cipherbird_aes256gcm_encrypt(pt, pt.count, symKey, symKey.count, nil, 0, &$0) }
        let apt = try buffer { cipherbird_aes256gcm_decrypt(act, act.count, symKey, symKey.count, nil, 0, &$0) }
        check("AES-256-GCM round-trip", apt == pt)
    } else { print("    AES-256-GCM unavailable on this CPU") }
    let ssKey = try buffer { cipherbird_sym_keygen(&$0) }
    let enc = try handle { cipherbird_stream_enc_create(ssKey, &$0) }
    defer { cipherbird_stream_enc_free(enc) }
    let header = try buffer { cipherbird_stream_enc_header(enc, &$0) }
    let m1 = Array("chunk-1".utf8), m2 = Array("chunk-2".utf8)
    let c1 = try buffer { cipherbird_stream_enc_push(enc, m1, m1.count, 0, &$0) }
    let c2 = try buffer { cipherbird_stream_enc_push(enc, m2, m2.count, 3, &$0) }
    let dec = try handle { cipherbird_stream_dec_create(ssKey, header, &$0) }
    defer { cipherbird_stream_dec_free(dec) }
    var tag: UInt8 = 0
    let p1 = try buffer { cipherbird_stream_dec_pull(dec, c1, c1.count, &tag, &$0) }
    let p2 = try buffer { cipherbird_stream_dec_pull(dec, c2, c2.count, &tag, &$0) }
    check("SecretStream chunked round-trip", String(decoding: p1 + p2, as: UTF8.self) == "chunk-1chunk-2")
}

section("\nASYMMETRIC") {
    let (edPub, edSec) = try keyPair { cipherbird_ed25519_keygen(&$0) }
    let sig = try buffer { cipherbird_ed25519_sign(abc, abc.count, edSec, edSec.count, &$0) }
    check("Ed25519 sign/verify", try verified(cipherbird_ed25519_verify(abc, abc.count, sig, sig.count, edPub, edPub.count)))
    var badSig = sig
    badSig[0] ^= 1
    check("Ed25519 corrupted signature verifies false",
          !(try verified(cipherbird_ed25519_verify(abc, abc.count, badSig, badSig.count, edPub, edPub.count))))
    let (xaPub, xaSec) = try keyPair { cipherbird_x25519_keygen(&$0) }
    let (xbPub, xbSec) = try keyPair { cipherbird_x25519_keygen(&$0) }
    let ss1 = try buffer { cipherbird_x25519_shared_secret(xaSec, xaSec.count, xbPub, xbPub.count, &$0) }
    let ss2 = try buffer { cipherbird_x25519_shared_secret(xbSec, xbSec.count, xaPub, xaPub.count, &$0) }
    check("X25519 ECDH agreement", ss1 == ss2)
    let (boxPub, boxSec) = try keyPair { cipherbird_box_keygen(&$0) }
    let (sPub, sSec) = try keyPair { cipherbird_box_keygen(&$0) }
    let bct = try buffer { cipherbird_box_encrypt(pt, pt.count, boxPub, boxPub.count, sSec, sSec.count, &$0) }
    let bpt = try buffer { cipherbird_box_decrypt(bct, bct.count, sPub, sPub.count, boxSec, boxSec.count, &$0) }
    check("Box authenticated round-trip", bpt == pt)
    let sealed = try buffer { cipherbird_sealedbox_encrypt(pt, pt.count, boxPub, boxPub.count, &$0) }
    let unsealed = try buffer {
        cipherbird_sealedbox_decrypt(sealed, sealed.count, boxPub, boxPub.count, boxSec, boxSec.count, &$0)
    }
    check("SealedBox anonymous round-trip", unsealed == pt)
}

section("\nVAULTS") {
    let vkey = try buffer { cipherbird_random_bytes(32, &$0) }
    let vault = try handle { cipherbird_vault_create(vkey, vkey.count, 0, &$0) }
    defer { cipherbird_vault_free(vault) }
    var pkt = CryptoPacket()
    try checked(cipherbird_vault_seal(vault, pt, pt.count, "ctx", &pkt))
    defer { cipherbird_packet_free(&pkt) }
    let vopen = try buffer { cipherbird_vault_open(vault, &pkt, "ctx", &$0) }
    check("SecureVault 4-layer round-trip", vopen == pt)
    var alice = CryptoAsymBundle(), bob = CryptoAsymBundle()
    try checked(cipherbird_asym_bundle_generate(&alice))
    defer { cipherbird_bundle_free(&alice) }
    try checked(cipherbird_asym_bundle_generate(&bob))
    defer { cipherbird_bundle_free(&bob) }
    let bobBoxPub = bytes(bob.box_public), aliceSignPub = bytes(alice.sign_public)
    var apkt = CryptoPacket()
    try checked(cipherbird_asym_vault_seal(&alice, bobBoxPub, bobBoxPub.count, pt, pt.count, "ctx", &apkt))
    defer { cipherbird_packet_free(&apkt) }
    let aopen = try buffer {
        cipherbird_asym_vault_open(&apkt, &bob, aliceSignPub, aliceSignPub.count, "ctx", &$0)
    }
    check("AsymmetricVault (Alice to Bob) round-trip", aopen == pt)
}

section("\nPOST-QUANTUM") {
    let (kemPub, kemSec) = try keyPair { cipherbird_ml_kem_keygen(1, &$0) }
    let (ssEnc, kemCt) = try encaps { cipherbird_ml_kem_encapsulate(kemPub, kemPub.count, 1, &$0) }
    let ssDec = try buffer { cipherbird_ml_kem_decapsulate(kemCt, kemCt.count, kemSec, kemSec.count, 1, &$0) }
    check("ML-KEM-768 encaps/decaps shared secret", ssEnc == ssDec && ssEnc.count == 32)
    let (hPub, hSec) = try keyPair { cipherbird_hybrid_kem_keygen(&$0) }
    let (hSsEnc, hCt) = try encaps { cipherbird_hybrid_kem_encapsulate(hPub, hPub.count, &$0) }
    let hSsDec = try buffer { cipherbird_hybrid_kem_decapsulate(hCt, hCt.count, hSec, hSec.count, &$0) }
    check("Hybrid X25519+ML-KEM-768 encaps/decaps", hSsEnc == hSsDec && hSsEnc.count == 32)
    let (dsaPub, dsaSec) = try keyPair { cipherbird_ml_dsa_keygen(1, &$0) }
    let dsaSig = try buffer { cipherbird_ml_dsa_sign(abc, abc.count, dsaSec, dsaSec.count, 1, &$0) }
    check("ML-DSA-65 sign/verify",
          try verified(cipherbird_ml_dsa_verify(abc, abc.count, dsaSig, dsaSig.count, dsaPub, dsaPub.count, 1)))
    let (slhPub, slhSec) = try keyPair { cipherbird_slh_dsa_keygen(1, 0, &$0) }
    let slhSig = try buffer { cipherbird_slh_dsa_sign(abc, abc.count, slhSec, slhSec.count, 1, 0, &$0) }
    check("SLH-DSA-128f sign/verify",
          try verified(cipherbird_slh_dsa_verify(abc, abc.count, slhSig, slhSig.count, slhPub, slhPub.count, 1, 0)))
}

section("\nBLS12-381") {
    let (blsPub, blsSec) = try keyPair { cipherbird_bls_keygen(&$0) }
    let blsSig = try buffer { cipherbird_bls_sign(abc, abc.count, blsSec, blsSec.count, &$0) }
    check("BLS sign/verify", try verified(cipherbird_bls_verify(abc, abc.count, blsSig, blsSig.count, blsPub, blsPub.count)))
}

section("\nKEYRING") {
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
    check("Keyring device==passphrase master (\(cipherbird_keyring_slot_count(kr)) slots)", mDev == mPass && mDev.count == 32)
    let wrong = failure { _ = try buffer { cipherbird_keyring_unlock_with_passphrase(kr2, "wrong pass", &$0) } }
    check("Keyring wrong passphrase raises CIPHERBIRD_E_VERIFY", wrong == CIPHERBIRD_E_VERIFY)
}

print(failures == 0 ? "\nSwift showcase OK" : "\nSwift showcase FAILED (\(failures) failures)")
exit(failures == 0 ? 0 : 1)
