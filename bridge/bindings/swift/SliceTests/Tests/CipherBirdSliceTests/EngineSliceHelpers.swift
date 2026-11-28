import CipherBirdC
import XCTest

/// An error string the C ABI returned instead of a buffer.
struct EngineError: Error, CustomStringConvertible {
    let description: String
}

/// The bytes of a C buffer, copied into Swift without freeing it.
func contents(_ buffer: CryptoBuffer) -> [UInt8] {
    guard let data = buffer.data else { return [] }
    return Array(UnsafeBufferPointer(start: data, count: buffer.len))
}

/// Takes the bytes out of a buffer result and frees both the buffer and any
/// error string, throwing when the engine reported an error.
func take(_ result: inout CryptoBufferResult) throws -> [UInt8] {
    if let error = result.error {
        let message = String(cString: error)
        cipherbird_str_free(error)
        throw EngineError(description: message)
    }
    let bytes = contents(result.buf)
    cipherbird_buffer_free(&result.buf)
    return bytes
}

/// Frees the error string of a status result, throwing when there was one.
func check(_ result: inout CryptoResult) throws {
    if let error = result.error {
        let message = String(cString: error)
        cipherbird_str_free(error)
        result.error = nil
        throw EngineError(description: message)
    }
    XCTAssertEqual(result.ok, 1)
}

/// Fresh random bytes from the engine.
func random(_ count: Int) throws -> [UInt8] {
    var result = cipherbird_random_bytes(count)
    return try take(&result)
}

/// Calls a C function that takes two byte strings, each as pointer and length.
func call(
    _ first: [UInt8],
    _ second: [UInt8],
    _ body: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> CryptoBufferResult
) -> CryptoBufferResult {
    first.withUnsafeBufferPointer { a in
        second.withUnsafeBufferPointer { b in body(a.baseAddress, a.count, b.baseAddress, b.count) }
    }
}

/// Calls a C verify function that takes message, signature and public key.
func verify(
    _ message: [UInt8],
    _ signature: [UInt8],
    _ publicKey: [UInt8],
    _ body: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> Int32
) -> Int32 {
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
