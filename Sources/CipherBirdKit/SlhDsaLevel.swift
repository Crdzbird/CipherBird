/// An SLH-DSA parameter set (FIPS 205), stateless hash-based signatures.
///
/// Each security level has a `small` variant (compact signatures, slower
/// signing) and a `fast` one (quicker signing, larger signatures). Its
/// security rests only on the hash function.
public enum SlhDsaLevel: Int32, CaseIterable, Sendable {
    /// 128-bit, small signatures, slower signing.
    case small128 = 0

    /// 128-bit, faster signing, larger signatures. The default.
    case fast128 = 1

    /// 192-bit, small signatures, slower signing.
    case small192 = 2

    /// 192-bit, faster signing, larger signatures.
    case fast192 = 3

    /// 256-bit, small signatures, slower signing.
    case small256 = 4

    /// 256-bit, faster signing, larger signatures.
    case fast256 = 5
}
