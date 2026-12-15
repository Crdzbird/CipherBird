/// An ML-DSA parameter set (FIPS 204), post-quantum signatures.
///
/// ``level65`` is the recommended default and the one the hybrid signature
/// uses.
public enum MlDsaLevel: Int32, CaseIterable, Sendable {
    /// ML-DSA-44, NIST security category 2.
    case level44 = 0

    /// ML-DSA-65, NIST category 3. The recommended default.
    case level65 = 1

    /// ML-DSA-87, NIST category 5.
    case level87 = 2
}
