/// CipherBird Swift recipes: composition in practice, on the C ABI v4.
///
/// Real-world flows that snap primitives together (no new crypto, just
/// wiring), calling the C ABI directly through the bridging header. Build with
/// the top-level Makefile target `swift-recipes`:
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/recipes.swift \
///            -L build/release -lcipherbird_c -Xlinker -rpath -Xlinker build/release -o build/swift_recipes
///
/// Shamir threshold splitting is C++ only (not in the C ABI), so this mirrors
/// five of the six recipes; see example/recipes.cpp for all six.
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

var pass = 0, fail = 0
func check(_ name: String, _ ok: Bool) {
    print("   \(ok ? "ok  " : "FAIL") \(name)"); ok ? (pass += 1) : (fail += 1)
}

/// Runs one recipe; an engine error counts as a failed check instead of ending the program.
func recipe(_ title: String, _ name: String, _ body: () throws -> Bool) {
    print("\n\(title)")
    do {
        check(name, try body())
    } catch {
        print("   error: \(error)")
        check(name, false)
    }
}

/// The CryptoStatus a body failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}

do {
    try checked(cipherbird_init())
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())): Recipes (Swift)")
let aad = Array("recipe/v1".utf8)

recipe("1. File-as-key vault  (media entropy, then MolecularVault)",
       "same file re-derives the key and opens the vault") {
    let tmp = NSTemporaryDirectory() + "cipherbird_swift_recipe_key.bin"
    var bytes = [UInt8]()
    for i in 0..<4096 { bytes.append(UInt8((i * 37 + 11) & 0xff)) }
    FileManager.default.createFile(atPath: tmp, contents: Data(bytes))
    defer { try? FileManager.default.removeItem(atPath: tmp) }

    func masterFromFile() throws -> [UInt8] {
        let h = try handle { cipherbird_entropy_from_file_deterministic(tmp, &$0) }
        defer { cipherbird_entropy_free(h) }
        var dk = CryptoDerivedKeys()
        try checked(cipherbird_entropy_derive_all(h, &dk))
        defer { cipherbird_derived_keys_free(&dk) }
        return Array(UnsafeBufferPointer(start: dk.vault_master_key.data, count: dk.vault_master_key.len))
    }
    let pt = Array("launch codes".utf8)
    let master = try masterFromFile()
    let env = try buffer {
        cipherbird_molecular_seal_with_key(pt, pt.count, master, master.count, aad, aad.count, &$0)
    }
    let master2 = try masterFromFile()
    let opened = try buffer {
        cipherbird_molecular_open_with_key(env, env.count, master2, master2.count, aad, aad.count, &$0)
    }
    return opened == pt
}

recipe("2. Post-quantum message  (hybrid KEM, then MolecularVault)",
       "hybrid-KEM secret opens the PQ-sealed message") {
    let (pub, sec) = try keyPair { cipherbird_hybrid_kem_keygen(&$0) }
    var enc = CryptoKemEncapsResult()
    try checked(cipherbird_hybrid_kem_encapsulate(pub, pub.count, &enc))
    defer { cipherbird_kem_encaps_free(&enc) }
    let ss = Array(UnsafeBufferPointer(start: enc.shared_secret.data, count: enc.shared_secret.len))
    let ct = Array(UnsafeBufferPointer(start: enc.ciphertext.data, count: enc.ciphertext.len))
    let pt = Array("see you at dawn".utf8)
    let env = try buffer { cipherbird_molecular_seal_with_key(pt, pt.count, ss, ss.count, aad, aad.count, &$0) }
    let ss2 = try buffer { cipherbird_hybrid_kem_decapsulate(ct, ct.count, sec, sec.count, &$0) }
    let opened = try buffer { cipherbird_molecular_open_with_key(env, env.count, ss2, ss2.count, aad, aad.count, &$0) }
    return opened == pt
}

recipe("3. Sign-then-seal  (hybrid signature inside MolecularVault)",
       "opened, and both Ed25519 and ML-DSA signatures verify") {
    let (pub, sec) = try keyPair { cipherbird_hybrid_sig_keygen(&$0) }
    let msg = Array("transfer 100 to acct #42".utf8)
    let sig = try buffer { cipherbird_hybrid_sig_sign(msg, msg.count, sec, sec.count, &$0) }
    let bundle = msg + sig
    let env = try buffer {
        cipherbird_molecular_seal(bundle, bundle.count, "outer passphrase", aad, aad.count, 2, 1 << 20, &$0)
    }
    let opened = try buffer { cipherbird_molecular_open(env, env.count, "outer passphrase", aad, aad.count, &$0) }
    let gotMsg = Array(opened[0..<msg.count]), gotSig = Array(opened[msg.count...])
    let ok = try verified(cipherbird_hybrid_sig_verify(gotMsg, gotMsg.count, gotSig, gotSig.count, pub, pub.count))
    return ok && gotMsg == msg
}

recipe("4. EVM wallet  (secp256k1, Keccak address, sign, ecrecover)",
       "ecrecover returns the signer public key (65B, v included)") {
    let (pub, sec) = try keyPair { cipherbird_secp256k1_keygen(&$0) }
    let tail = Array(pub[1...])
    let addrHash = try buffer { cipherbird_keccak256(tail, tail.count, &$0) }
    print("      address 0x\(hex(Array(addrHash[12..<32])))")
    let tx = Array("transfer 1 ETH".utf8)
    let digest = try buffer { cipherbird_keccak256(tx, tx.count, &$0) }
    let sig = try buffer { cipherbird_secp256k1_sign(digest, sec, sec.count, &$0) }
    let recovered = try buffer { cipherbird_secp256k1_recover(digest, sig, &$0) }
    return sig.count == 65 && recovered == pub
}

recipe("5. Keyring-guarded vault  (Keyring unlock, then MolecularVault key)",
       "either keyring factor unlocks the same MolecularVault master") {
    let deviceKey = try buffer { cipherbird_random_bytes(32, &$0) }
    let kr = try handle { cipherbird_keyring_create(&$0) }
    defer { cipherbird_keyring_free(kr) }
    try checked(cipherbird_keyring_add_device_slot(kr, deviceKey, deviceKey.count))
    try checked(cipherbird_keyring_add_passphrase_slot(kr, "cross-device pass", 0))
    let blob = try buffer { cipherbird_keyring_serialise(kr, &$0) }
    let kr2 = try handle { cipherbird_keyring_deserialise(blob, blob.count, &$0) }
    defer { cipherbird_keyring_free(kr2) }
    let master = try buffer { cipherbird_keyring_unlock_with_device(kr2, deviceKey, deviceKey.count, &$0) }
    let pt = Array("root secret".utf8)
    let env = try buffer { cipherbird_molecular_seal_with_key(pt, pt.count, master, master.count, aad, aad.count, &$0) }
    let master2 = try buffer { cipherbird_keyring_unlock_with_passphrase(kr2, "cross-device pass", &$0) }
    let opened = try buffer { cipherbird_molecular_open_with_key(env, env.count, master2, master2.count, aad, aad.count, &$0) }
    return opened == pt && master == master2
}

print("\n6. Errors carry the engine status")
check("engine ABI major is 4", cipherbird_abi_version() >> 16 == 4)
do {
    let key = try buffer { cipherbird_random_bytes(32, &$0) }
    let pt = Array("tamper me".utf8)
    var env = try buffer { cipherbird_molecular_seal_with_key(pt, pt.count, key, key.count, aad, aad.count, &$0) }
    env[env.count - 1] ^= 1
    let tampered = failure {
        _ = try buffer { cipherbird_molecular_open_with_key(env, env.count, key, key.count, aad, aad.count, &$0) }
    }
    check("tampered envelope raises CIPHERBIRD_E_VERIFY", tampered == CIPHERBIRD_E_VERIFY)
    let short = Array(key[0..<16])
    let wrongLength = failure {
        _ = try buffer { cipherbird_molecular_seal_with_key(pt, pt.count, short, short.count, aad, aad.count, &$0) }
    }
    check("16-byte master key raises CIPHERBIRD_E_ARGUMENT", wrongLength == CIPHERBIRD_E_ARGUMENT)
} catch {
    print("   error: \(error)")
    check("error statuses", false)
}

print("\n\(pass) passed, \(fail) failed, recipes \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
