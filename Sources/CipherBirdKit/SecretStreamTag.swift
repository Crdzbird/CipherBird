/// The tag each SecretStream chunk carries, authenticated with it.
public enum SecretStreamTag: UInt8, CaseIterable, Sendable {
    /// An ordinary chunk.
    case message = 0

    /// The end of a set of chunks that belong together, not of the stream.
    case push = 1

    /// An ordinary chunk after which both sides switch to a fresh key.
    case rekey = 2

    /// The last chunk. A stream that ends without one was cut short.
    case finalChunk = 3
}
