import Foundation

/// One chunk a ``SecretStreamDecryptor`` opened: its plaintext and the tag
/// the writer gave it.
public struct SecretStreamChunk: Sendable {
    /// The decrypted bytes.
    public let plaintext: Data

    /// The authenticated tag of the chunk.
    public let tag: SecretStreamTag

    /// Whether this is the last chunk of the stream.
    public var isFinal: Bool { tag == .finalChunk }
}
