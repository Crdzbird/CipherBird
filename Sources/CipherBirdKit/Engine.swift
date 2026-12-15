import CipherBird
import Foundation

/// The plumbing between the Swift API and the C ABI: one-time engine start,
/// status checks, borrowed input pointers and owned output buffers.
enum Engine {
    /// The ABI major version this wrapper was written against.
    static let abiMajor: UInt32 = 4

    /// The ABI minor version this wrapper needs at least.
    static let abiMinor: UInt32 = 0

    /// The outcome of starting the engine, computed once per process.
    static let startup: CipherBirdError? = start()

    private static func start() -> CipherBirdError? {
        let status = cipherbird_init()
        if status != CIPHERBIRD_OK {
            return CipherBirdError(engineStatus: status)
        }
        let abi = cipherbird_abi_version()
        if abi >> 16 != abiMajor || abi & 0xFFFF < abiMinor {
            return CipherBirdError(
                status: .unavailable,
                message: "the engine speaks C ABI \(abi >> 16).\(abi & 0xFFFF); CipherBirdKit needs \(abiMajor).\(abiMinor) or a later minor"
            )
        }
        return nil
    }

    /// Starts the engine on first use and throws if it could not start.
    static func ready() throws {
        if let failure = startup {
            throw failure
        }
    }

    /// Throws the engine's error unless status is CIPHERBIRD_OK.
    static func check(_ status: CryptoStatus) throws {
        if status != CIPHERBIRD_OK {
            throw CipherBirdError(engineStatus: status)
        }
    }

    /// The answer of a check function: true for CIPHERBIRD_OK, false for
    /// CIPHERBIRD_E_VERIFY, a thrown error for any other status.
    static func verified(_ status: CryptoStatus) throws -> Bool {
        if status == CIPHERBIRD_OK {
            return true
        }
        if status == CIPHERBIRD_E_VERIFY {
            return false
        }
        throw CipherBirdError(engineStatus: status)
    }

    /// A copy of the bytes of an engine buffer, empty for a zeroed one.
    static func copy(_ buffer: CryptoBuffer) -> Data {
        guard let bytes = buffer.data, buffer.len > 0 else {
            return Data()
        }
        return Data(bytes: bytes, count: buffer.len)
    }

    /// Runs a call that writes a CryptoBuffer and returns a copy of its bytes,
    /// freeing (and so wiping) the engine's buffer.
    static func data(_ call: (UnsafeMutablePointer<CryptoBuffer>) -> CryptoStatus) throws -> Data {
        try ready()
        var out = CryptoBuffer()
        defer { cipherbird_buffer_free(&out) }
        try check(call(&out))
        return copy(out)
    }

    /// Runs a call that writes a CryptoBuffer holding secret bytes and moves
    /// them into SecretBytes, wiping the engine's buffer.
    static func secret(_ call: (UnsafeMutablePointer<CryptoBuffer>) -> CryptoStatus) throws -> SecretBytes {
        try ready()
        var out = CryptoBuffer()
        defer { cipherbird_buffer_free(&out) }
        try check(call(&out))
        return SecretBytes(copying: out)
    }

    /// Runs a call that writes a CryptoKeyPair and returns it, freeing the
    /// engine's copy.
    static func keyPair(_ call: (UnsafeMutablePointer<CryptoKeyPair>) -> CryptoStatus) throws -> KeyPair {
        try ready()
        var out = CryptoKeyPair()
        defer { cipherbird_keypair_free(&out) }
        try check(call(&out))
        return KeyPair(
            publicKey: copy(out.public_key),
            secretKey: SecretBytes(copying: out.secret_key)
        )
    }

    /// Runs a call that writes a CryptoKemEncapsResult and returns it,
    /// freeing the engine's copy.
    static func encapsulation(_ call: (UnsafeMutablePointer<CryptoKemEncapsResult>) -> CryptoStatus) throws -> Encapsulation {
        try ready()
        var out = CryptoKemEncapsResult()
        defer { cipherbird_kem_encaps_free(&out) }
        try check(call(&out))
        return Encapsulation(
            ciphertext: copy(out.ciphertext),
            sharedSecret: SecretBytes(copying: out.shared_secret)
        )
    }

    /// Calls body with a borrowed pointer to the bytes and their count; the
    /// pointer is nil for empty input, which the C ABI accepts with length 0.
    static func borrow<R>(
        _ bytes: some ContiguousBytes,
        _ body: (UnsafePointer<UInt8>?, Int) throws -> R
    ) rethrows -> R {
        try bytes.withUnsafeBytes { raw in
            try body(raw.count == 0 ? nil : raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
    }

    /// Calls body with a NUL-terminated copy of the bytes, wiped afterwards.
    /// Throws an argument error when the bytes contain a NUL, which the C
    /// string would silently cut at.
    static func cString<R>(
        _ bytes: some ContiguousBytes,
        _ what: String,
        _ body: (UnsafePointer<CChar>) throws -> R
    ) throws -> R {
        try bytes.withUnsafeBytes { raw in
            if raw.contains(0) {
                throw CipherBirdError(status: .argument, message: "\(what) contains a NUL byte")
            }
            let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: raw.count + 1, alignment: 1)
            defer {
                memset_s(copy.baseAddress, copy.count, 0, copy.count)
                copy.deallocate()
            }
            copy.copyMemory(from: raw)
            copy[raw.count] = 0
            return try body(copy.bindMemory(to: CChar.self).baseAddress!)
        }
    }

    /// Calls body with pointer and length arrays over a list of byte strings,
    /// the shape the C ABI's list functions (BLS aggregation) take.
    static func borrowList<R>(
        _ items: [Data],
        _ body: (UnsafePointer<UnsafePointer<UInt8>?>, UnsafePointer<Int>) throws -> R
    ) rethrows -> R {
        let joined = items.reduce(into: Data()) { $0.append($1) }
        let lengths = items.map(\.count)
        return try joined.withUnsafeBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress
            var offset = 0
            var pointers: [UnsafePointer<UInt8>?] = []
            for length in lengths {
                pointers.append(length == 0 ? nil : base.map { $0 + offset })
                offset += length
            }
            return try body(pointers, lengths)
        }
    }
}
