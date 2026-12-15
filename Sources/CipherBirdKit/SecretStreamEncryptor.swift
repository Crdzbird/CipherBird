import CipherBird
import Foundation

/// The writing end of a SecretStream (libsodium
/// `crypto_secretstream_xchacha20poly1305`): a long message encrypted in
/// chunks, each authenticated with its position, so a reader detects a
/// chunk that was altered, reordered, dropped or repeated, and a stream that
/// was cut short.
///
/// Send ``header`` first, then every chunk ``push(_:tag:)`` returns, in
/// order, and end with ``finish(_:)``. Each chunk is 17 bytes longer than its
/// plaintext; chunk boundaries are visible, so frame each chunk with its
/// length. The native state, including the key, is wiped on release.
///
/// An encryptor is not thread-safe: use it from one thread or task at a
/// time.
public final class SecretStreamEncryptor {
    private let handle: OpaquePointer

    /// The 24-byte header the reader needs before the first chunk. Not
    /// secret.
    public let header: Data

    /// Whether the final chunk was written; nothing can be pushed after it.
    public private(set) var isFinished = false

    /// Starts a stream under a key.
    ///
    /// - Parameter key: A 32-byte key, such as one from
    ///   ``CipherBird/symKeygen()``.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key that is not 32 bytes.
    public init(key: some ContiguousBytes) throws {
        try Engine.ready()
        var out: CryptoStreamEncHandle?
        try Engine.borrow(key) { k, n in
            guard n == 32 else {
                throw CipherBirdError(status: .argument, message: "SecretStream key must be 32 bytes, got \(n)")
            }
            try Engine.check(cipherbird_stream_enc_create(k, &out))
        }
        guard let created = out else {
            throw CipherBirdError(status: .internal, message: "SecretStream encryptor was not created")
        }
        handle = created
        do {
            header = try Engine.data { cipherbird_stream_enc_header(created, $0) }
        } catch {
            cipherbird_stream_enc_free(created)
            throw error
        }
    }

    deinit {
        cipherbird_stream_enc_free(handle)
    }

    /// Encrypts the next chunk.
    ///
    /// - Parameters:
    ///   - chunk: The plaintext of this chunk.
    ///   - tag: The chunk's tag; ``SecretStreamTag/message`` by default.
    ///     ``SecretStreamTag/finalChunk`` ends the stream, as ``finish(_:)``
    ///     does.
    /// - Returns: The encrypted chunk, 17 bytes longer than `chunk`.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/state`` after the
    ///   final chunk.
    public func push(_ chunk: some ContiguousBytes, tag: SecretStreamTag = .message) throws -> Data {
        guard !isFinished else {
            throw CipherBirdError(status: .state, message: "SecretStream already finished")
        }
        let sealed = try Engine.borrow(chunk) { p, n in
            try Engine.data { cipherbird_stream_enc_push(handle, p, n, tag.rawValue, $0) }
        }
        isFinished = tag == .finalChunk
        return sealed
    }

    /// Encrypts the final chunk, empty unless `lastChunk` is given.
    ///
    /// - Parameter lastChunk: The plaintext of the final chunk; empty by
    ///   default.
    /// - Returns: The encrypted final chunk.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/state`` if the
    ///   stream already finished.
    public func finish(_ lastChunk: some ContiguousBytes = Data()) throws -> Data {
        try push(lastChunk, tag: .finalChunk)
    }
}
