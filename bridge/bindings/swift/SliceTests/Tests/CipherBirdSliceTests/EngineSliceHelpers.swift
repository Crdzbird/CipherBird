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

/// Bytes of a hex string.
func bytes(_ hex: String) -> [UInt8] {
    var out: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        out.append(UInt8(hex[index..<next], radix: 16) ?? 0)
        index = next
    }
    return out
}
