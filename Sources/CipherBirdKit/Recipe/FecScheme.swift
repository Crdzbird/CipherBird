/// Forward error correction a ``CipherBirdRecipe`` can apply to its
/// envelope, so it survives a bounded number of flipped bits, for example
/// in a carrier that is recompressed in transit. Classic codes, not
/// cryptography.
public enum FecScheme: Int32, CaseIterable, Sendable {
    /// No redundancy.
    case none = 0

    /// Each bit three times; corrects one error per triple. About three
    /// times larger.
    case repetition3 = 1

    /// Each bit five times; corrects two errors per group. About five times
    /// larger.
    case repetition5 = 2

    /// Hamming(7,4): corrects one error per 7-bit block. About 7/4 larger.
    case hamming74 = 3
}
