/// The hash family under SLH-DSA.
public enum SlhDsaHash: Int32, CaseIterable, Sendable {
    /// The SHA-2 family. The default.
    case sha2 = 0

    /// The SHAKE (SHA-3) family.
    case shake = 1
}
