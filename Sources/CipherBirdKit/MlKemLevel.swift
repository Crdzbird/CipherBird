/// An ML-KEM parameter set (FIPS 203), post-quantum key encapsulation.
///
/// ``level768`` is the recommended default and the one the hybrid KEM uses.
public enum MlKemLevel: Int32, CaseIterable, Sendable {
    /// ML-KEM-512, NIST security category 1.
    case level512 = 0

    /// ML-KEM-768, NIST category 3. The recommended default.
    case level768 = 1

    /// ML-KEM-1024, NIST category 5.
    case level1024 = 2
}
