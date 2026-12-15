import CipherBird
import Foundation

/// Secret key material that is overwritten with zeros when the last
/// reference to it goes away.
///
/// Every secret the library returns (secret keys, shared secrets, derived
/// keys) is a `SecretBytes`. The bytes live in their own allocation, never in
/// a `Data` or `Array` that Swift may copy around, and `deinit` wipes them
/// before the memory is released. Pass a `SecretBytes` straight back to any
/// function that takes a key: it conforms to `ContiguousBytes`, like `Data`
/// and `[UInt8]`.
///
/// ```swift
/// let key = try CipherBird.symKeygen()
/// let sealed = try CipherBird.xchacha20Encrypt(message, key: key)
/// ```
///
/// A `SecretBytes` is immutable, so it can be shared between threads. Copies
/// made with ``copyData()`` or ``withUnsafeBytes(_:)`` are the caller's to
/// protect.
public final class SecretBytes: ContiguousBytes, @unchecked Sendable {
    private let base: UnsafeMutableRawPointer

    /// The number of bytes.
    public let count: Int

    /// Copies `bytes` into a new secret allocation. The caller still owns
    /// the original and should clear it if it can.
    ///
    /// - Parameter bytes: The secret, for example a key read from the
    ///   Keychain.
    public init(_ bytes: some ContiguousBytes) {
        (base, count) = bytes.withUnsafeBytes(Self.allocate)
    }

    /// Copies an engine buffer; the caller frees (and so wipes) the buffer.
    init(copying buffer: CryptoBuffer) {
        let length = buffer.data == nil ? 0 : buffer.len
        (base, count) = Self.allocate(UnsafeRawBufferPointer(start: buffer.data, count: length))
    }

    private static func allocate(_ raw: UnsafeRawBufferPointer) -> (UnsafeMutableRawPointer, Int) {
        let base = UnsafeMutableRawPointer.allocate(byteCount: max(raw.count, 1), alignment: 16)
        if let source = raw.baseAddress {
            base.copyMemory(from: source, byteCount: raw.count)
        }
        return (base, raw.count)
    }

    deinit {
        memset_s(base, max(count, 1), 0, max(count, 1))
        base.deallocate()
    }

    /// Calls `body` with the secret bytes, which are valid only inside it.
    ///
    /// - Parameter body: Reads the bytes; must not keep the pointer.
    /// - Returns: What `body` returns.
    /// - Throws: What `body` throws.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: base, count: count))
    }

    /// A copy of the bytes as `Data`, for storing the secret somewhere, such
    /// as the Keychain. The copy is not wiped on release; keep it short-lived.
    ///
    /// - Returns: The secret bytes.
    public func copyData() -> Data {
        Data(bytes: base, count: count)
    }
}

extension SecretBytes: CustomStringConvertible {
    /// A description that never shows the bytes, so a secret logged by
    /// mistake does not leak.
    public var description: String { "SecretBytes(\(count) bytes)" }
}
