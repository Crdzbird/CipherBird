import CipherBird
import Foundation

/// The common shapes of C ABI calls, so each public function is one line
/// over borrowed inputs.
extension CipherBird {
    /// A C call over two byte strings that writes a buffer.
    typealias TwoInputCall = (
        UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<CryptoBuffer>?
    ) -> CryptoStatus

    /// A C call over three byte strings that writes a buffer.
    typealias ThreeInputCall = (
        UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int,
        UnsafeMutablePointer<CryptoBuffer>?
    ) -> CryptoStatus

    /// A C check over three byte strings (message, signature, key).
    typealias ThreeInputCheck = (
        UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int
    ) -> CryptoStatus

    /// Runs a two-input call and returns its output.
    static func call(_ a: some ContiguousBytes, _ b: some ContiguousBytes, _ body: TwoInputCall) throws -> Data {
        try Engine.borrow(a) { pa, na in
            try Engine.borrow(b) { pb, nb in try Engine.data { body(pa, na, pb, nb, $0) } }
        }
    }

    /// Runs a three-input call and returns its output.
    static func call(
        _ a: some ContiguousBytes,
        _ b: some ContiguousBytes,
        _ c: some ContiguousBytes,
        _ body: ThreeInputCall
    ) throws -> Data {
        try Engine.borrow(a) { pa, na in
            try Engine.borrow(b) { pb, nb in
                try Engine.borrow(c) { pc, nc in try Engine.data { body(pa, na, pb, nb, pc, nc, $0) } }
            }
        }
    }

    /// Runs a three-input check: true for a valid one, false for
    /// CIPHERBIRD_E_VERIFY, a thrown error for anything else.
    static func check(
        _ a: some ContiguousBytes,
        _ b: some ContiguousBytes,
        _ c: some ContiguousBytes,
        _ body: ThreeInputCheck
    ) throws -> Bool {
        try Engine.ready()
        return try Engine.borrow(a) { pa, na in
            try Engine.borrow(b) { pb, nb in
                try Engine.borrow(c) { pc, nc in try Engine.verified(body(pa, na, pb, nb, pc, nc)) }
            }
        }
    }
}
