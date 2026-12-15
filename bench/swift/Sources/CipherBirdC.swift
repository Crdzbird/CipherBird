import Foundation

/// Calls into the CipherBird C ABI the way bridge/bindings/swift/cli does:
/// check the CryptoStatus, copy the result into Swift arrays, free the
/// engine's buffers.
enum CipherBirdC {
    /// Aborts with the status name and cipherbird_last_error() unless `status` is CIPHERBIRD_OK.
    static func check(_ status: CryptoStatus) {
        if status != CIPHERBIRD_OK {
            let name = String(cString: cipherbird_status_name(status))
            Checks.require(false, "cipherbird call failed: \(name): \(String(cString: cipherbird_last_error()))")
        }
    }

    /// Runs a call that writes a CryptoBuffer and returns its bytes, freeing the buffer.
    static func buffer(_ call: (inout CryptoBuffer) -> CryptoStatus) -> [UInt8] {
        var out = CryptoBuffer()
        check(call(&out))
        defer { cipherbird_buffer_free(&out) }
        return Array(UnsafeBufferPointer(start: out.data, count: out.len))
    }

    /// Runs a call that writes a CryptoKeyPair and returns (public, secret), freeing the pair.
    static func keyPair(_ call: (inout CryptoKeyPair) -> CryptoStatus) -> (pub: [UInt8], sec: [UInt8]) {
        var kp = CryptoKeyPair()
        check(call(&kp))
        defer { cipherbird_keypair_free(&kp) }
        return (Array(UnsafeBufferPointer(start: kp.public_key.data, count: kp.public_key.len)),
                Array(UnsafeBufferPointer(start: kp.secret_key.data, count: kp.secret_key.len)))
    }

    /// Runs a call that writes a CryptoKemEncapsResult and returns (ciphertext, shared secret).
    static func encaps(_ call: (inout CryptoKemEncapsResult) -> CryptoStatus) -> (ct: [UInt8], ss: [UInt8]) {
        var r = CryptoKemEncapsResult()
        check(call(&r))
        defer { cipherbird_kem_encaps_free(&r) }
        return (Array(UnsafeBufferPointer(start: r.ciphertext.data, count: r.ciphertext.len)),
                Array(UnsafeBufferPointer(start: r.shared_secret.data, count: r.shared_secret.len)))
    }

    /// True for CIPHERBIRD_OK, false for CIPHERBIRD_E_VERIFY; any other status aborts.
    static func verified(_ status: CryptoStatus) -> Bool {
        if status == CIPHERBIRD_E_VERIFY { return false }
        check(status)
        return true
    }

    /// True when the loaded engine was built with every bit of `feature`.
    static func has(_ feature: UInt32) -> Bool { cipherbird_features() & feature == feature }
}
