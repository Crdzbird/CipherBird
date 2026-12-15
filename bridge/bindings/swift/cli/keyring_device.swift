/// Platform factor provider example: a device-bound key from the Apple
/// Keychain feeding the CipherBird keyring's device slot, over the C ABI (v4).
///
/// This is the DEFAULT single-device path: the master key is wrapped under a
/// 32-byte key that lives in the Keychain and never leaves the device. Add a
/// passphrase slot (see the other demos) to opt into cross-device.
///
/// PRODUCTION HARDENING (one-line change): gate retrieval behind biometrics
/// and use the data-protection keychain so Face ID / Touch ID is required to
/// unlock: create the access control with
/// `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.userPresence], nil)`,
/// set it as `kSecAttrAccessControl` instead of `kSecAttrAccessible`, and set
/// `kSecUseDataProtectionKeychain` to true (required on iOS).
///
/// On Apple Silicon / Secure Enclave devices you can instead use CryptoKit
/// `SecureEnclave.P256.KeyAgreement` and derive the 32 bytes via HKDF over a
/// key agreement with a fixed peer key, which is fully non-exportable.
///
/// Build and run with the Makefile target `swift-keyring`:
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/keyring_device.swift \
///       -framework Security -L build/release -lcipherbird_c \
///       -Xlinker -rpath -Xlinker build/release -o build/kd && ./build/kd

import Foundation
import Security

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

private let kAccount = "cryptolib.device.factor"
private let kService = "com.cryptolib.keyring"

private func loadFactor() -> [UInt8]? {
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: kAccount,
        kSecAttrService as String: kService,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
          let d = item as? Data, d.count == 32 else { return nil }
    return [UInt8](d)
}

/// Returns the device's 32-byte factor key, creating and storing it on first use.
private func deviceFactorKey() -> [UInt8] {
    if let existing = loadFactor() { return existing }
    var key = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, 32, &key)
    let add: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: kAccount,
        kSecAttrService as String: kService,
        kSecValueData as String: Data(key),
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    ]
    SecItemDelete(add as CFDictionary)
    SecItemAdd(add as CFDictionary, nil)
    return key
}

private func deleteFactor() {
    SecItemDelete([
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: kAccount,
        kSecAttrService as String: kService,
    ] as CFDictionary)
}

func run() throws {
    try checked(cipherbird_init())
    deleteFactor()

    let factor = deviceFactorKey()
    let kr = try handle { cipherbird_keyring_create(&$0) }
    defer { cipherbird_keyring_free(kr) }
    try checked(cipherbird_keyring_add_device_slot(kr, factor, factor.count))
    let blob = try buffer { cipherbird_keyring_serialise(kr, &$0) }
    print("enrolled: \(cipherbird_keyring_slot_count(kr)) device slot, envelope \(blob.count) bytes")

    let factor2 = deviceFactorKey()
    print("keychain factor stable across calls: \(factor == factor2)")
    let kr2 = try handle { cipherbird_keyring_deserialise(blob, blob.count, &$0) }
    defer { cipherbird_keyring_free(kr2) }
    let master = try buffer { cipherbird_keyring_unlock_with_device(kr2, factor2, factor2.count, &$0) }
    print("unlocked master via Keychain factor: true (\(master.count) bytes)")

    let wrong = [UInt8](repeating: 0, count: 32)
    var rejected: CipherBirdError? = nil
    do {
        _ = try buffer { cipherbird_keyring_unlock_with_device(kr2, wrong, wrong.count, &$0) }
    } catch let e as CipherBirdError {
        rejected = e
    }
    print("wrong device key rejected: \(rejected?.status == CIPHERBIRD_E_VERIFY) (\(rejected.map { $0.name } ?? "no error"))")
    guard factor == factor2, master.count == 32, rejected?.status == CIPHERBIRD_E_VERIFY else {
        throw CipherBirdError(CIPHERBIRD_E_FAILED)
    }
    deleteFactor()
}

do {
    try run()
    print("Device-factor (Keychain) demo OK")
} catch {
    deleteFactor()
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
