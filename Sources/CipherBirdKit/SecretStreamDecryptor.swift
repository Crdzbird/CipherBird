import CipherBird
import Foundation

/// The reading end of a SecretStream: opens the chunks of a
/// ``SecretStreamEncryptor`` in order.
///
/// A stream is complete only when a chunk with ``SecretStreamChunk/isFinal``
/// arrived; treat input that ends earlier as truncated. The native state,
/// including the key, is wiped on release.
///
/// A decryptor is not thread-safe: use it from one thread or task at a time.
public final class SecretStreamDecryptor {
    private let handle: OpaquePointer

    /// Whether the final chunk was read; nothing can be pulled after it.
    public private(set) var isFinished = false

    /// Opens a stream.
    ///
    /// - Parameters:
    ///   - key: The 32-byte key the stream was written with.
    ///   - header: The 24-byte ``SecretStreamEncryptor/header``.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key or header of the wrong size.
    public init(key: some ContiguousBytes, header: some ContiguousBytes) throws {
        try Engine.ready()
        var out: CryptoStreamDecHandle?
        try Engine.borrow(key) { k, nk in
            try Engine.borrow(header) { h, nh in
                guard nk == 32, nh == 24 else {
                    throw CipherBirdError(
                        status: .argument,
                        message: "SecretStream needs a 32-byte key and a 24-byte header, got \(nk) and \(nh)"
                    )
                }
                try Engine.check(cipherbird_stream_dec_create(k, h, &out))
            }
        }
        guard let created = out else {
            throw CipherBirdError(status: .internal, message: "SecretStream decryptor was not created")
        }
        handle = created
    }

    deinit {
        cipherbird_stream_dec_free(handle)
    }

    /// Decrypts the next chunk.
    ///
    /// - Parameter ciphertext: The next chunk, exactly as pushed.
    /// - Returns: Its plaintext and tag.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` for a
    ///   chunk that was altered, reordered or is not the next one, and
    ///   ``CipherBirdStatus/state`` after the final chunk.
    public func pull(_ ciphertext: some ContiguousBytes) throws -> SecretStreamChunk {
        guard !isFinished else {
            throw CipherBirdError(status: .state, message: "SecretStream already finished")
        }
        var rawTag: UInt8 = 0
        let plaintext = try Engine.borrow(ciphertext) { c, n in
            try Engine.data { cipherbird_stream_dec_pull(handle, c, n, &rawTag, $0) }
        }
        guard let tag = SecretStreamTag(rawValue: rawTag) else {
            throw CipherBirdError(status: .format, message: "SecretStream chunk has unknown tag \(rawTag)")
        }
        isFinished = tag == .finalChunk
        return SecretStreamChunk(plaintext: plaintext, tag: tag)
    }
}
