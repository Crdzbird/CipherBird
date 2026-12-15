import CipherBirdC
import XCTest

/// A failed engine call: the CryptoStatus the C ABI returned, its constant
/// name, and the message cipherbird_last_error() gave right after the call.
/// A failure of the test itself (a missing fixture, bad hex) carries
/// CIPHERBIRD_E_FAILED and the name "test".
struct EngineError: Error, CustomStringConvertible {
    let status: CryptoStatus
    let name: String
    let message: String

    init(status: CryptoStatus) {
        message = String(cString: cipherbird_last_error())
        name = String(cString: cipherbird_status_name(status))
        self.status = status
    }

    init(description: String) {
        status = CIPHERBIRD_E_FAILED
        name = "test"
        message = description
    }

    var description: String { "\(name): \(message)" }
}

/// The bytes of a C buffer, copied into Swift without freeing it.
func contents(_ buffer: CryptoBuffer) -> [UInt8] {
    guard let data = buffer.data else { return [] }
    return Array(UnsafeBufferPointer(start: data, count: buffer.len))
}

/// Throws an EngineError unless the status is CIPHERBIRD_OK.
func check(_ status: CryptoStatus) throws {
    if status != CIPHERBIRD_OK { throw EngineError(status: status) }
}

/// Runs a call that writes a CryptoBuffer and returns its bytes, freeing the
/// buffer; throws the engine's error when the call fails.
func take(_ call: (inout CryptoBuffer) -> CryptoStatus) throws -> [UInt8] {
    var out = CryptoBuffer()
    try check(call(&out))
    defer { cipherbird_buffer_free(&out) }
    return contents(out)
}

/// Runs a call that writes a CryptoKeyPair and returns (public, secret).
func pair(_ call: (inout CryptoKeyPair) -> CryptoStatus) throws -> ([UInt8], [UInt8]) {
    var kp = CryptoKeyPair()
    try check(call(&kp))
    defer { cipherbird_keypair_free(&kp) }
    return (contents(kp.public_key), contents(kp.secret_key))
}

/// The status a throwing step failed with, or CIPHERBIRD_OK if it did not throw.
func status(of body: () throws -> Void) -> CryptoStatus {
    do {
        try body()
    } catch let error as EngineError {
        return error.status
    } catch {
        return CIPHERBIRD_E_INTERNAL
    }
    return CIPHERBIRD_OK
}

/// Fresh random bytes from the engine.
func random(_ count: Int) throws -> [UInt8] {
    try take { cipherbird_random_bytes(count, &$0) }
}

/// Calls a C function that takes two byte strings, each as pointer and
/// length, and writes a buffer.
func call(
    _ first: [UInt8],
    _ second: [UInt8],
    _ body: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, inout CryptoBuffer) -> CryptoStatus
) throws -> [UInt8] {
    try first.withUnsafeBufferPointer { a in
        try second.withUnsafeBufferPointer { b in
            try take { body(a.baseAddress, a.count, b.baseAddress, b.count, &$0) }
        }
    }
}

/// Calls a C verify function that takes message, signature and public key,
/// and returns its status: CIPHERBIRD_OK when the signature holds.
func verify(
    _ message: [UInt8],
    _ signature: [UInt8],
    _ publicKey: [UInt8],
    _ body: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> CryptoStatus
) -> CryptoStatus {
    message.withUnsafeBufferPointer { m in
        signature.withUnsafeBufferPointer { s in
            publicKey.withUnsafeBufferPointer { body(m.baseAddress, m.count, s.baseAddress, s.count, $0.baseAddress, $0.count) }
        }
    }
}

/// Lowercase hex of bytes.
func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Bytes of a hex string; odd lengths and non-hex digits are a test failure.
func bytes(_ hex: String) throws -> [UInt8] {
    let digits = Array(hex.utf8)
    guard digits.count % 2 == 0 else {
        throw EngineError(description: "hex of odd length \(digits.count)")
    }
    return try stride(from: 0, to: digits.count, by: 2).map { index in
        let pair = String(decoding: digits[index..<index + 2], as: UTF8.self)
        guard let byte = UInt8(pair, radix: 16) else {
            throw EngineError(description: "not a hex byte: \(pair)")
        }
        return byte
    }
}

/// The URL of a test fixture bundled with this package.
func fixture(_ name: String, _ ext: String) throws -> URL {
    guard let url = Bundle.module.url(forResource: name, withExtension: ext, subdirectory: "Fixtures") else {
        throw EngineError(description: "missing fixture \(name).\(ext)")
    }
    return url
}

/// The 16-bit little-endian samples of raw PCM.
func samples(ofPcm data: Data) -> [Int16] {
    stride(from: 0, to: data.count - 1, by: 2).map { Int16(bitPattern: UInt16(data[$0]) | UInt16(data[$0 + 1]) << 8) }
}

/// The 16-bit samples of the data chunk of a canonical PCM WAV file.
func samples(ofWav data: Data) throws -> [Int16] {
    let bytes = [UInt8](data)
    var offset = 12
    while offset + 8 <= bytes.count {
        let tag = String(decoding: bytes[offset..<offset + 4], as: UTF8.self)
        let size = Int(bytes[offset + 4]) | Int(bytes[offset + 5]) << 8 | Int(bytes[offset + 6]) << 16 | Int(bytes[offset + 7]) << 24
        if tag == "data" {
            return samples(ofPcm: Data(bytes[(offset + 8)..<min(offset + 8 + size, bytes.count)]))
        }
        offset += 8 + size
    }
    throw EngineError(description: "no data chunk in the stego output")
}
