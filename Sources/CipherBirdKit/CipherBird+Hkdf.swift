import CipherBird
import Foundation

extension CipherBird {
    /// HKDF-SHA-256 (RFC 5869) in one step: extract a pseudorandom key from
    /// `ikm` and expand it to `length` bytes bound to `info`.
    ///
    /// Use it to turn a shared secret into keys, one `info` per purpose.
    ///
    /// - Parameters:
    ///   - ikm: The input key material, such as a KEM shared secret.
    ///   - salt: An optional salt; empty uses the RFC's all-zero salt.
    ///   - info: What the key is for, such as `Data("chat v1 send".utf8)`.
    ///   - length: The key length in bytes, at most 8160; 32 by default.
    /// - Returns: The derived key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for an
    ///   out-of-range length.
    public static func hkdfDerive(
        _ ikm: some ContiguousBytes,
        salt: some ContiguousBytes = Data(),
        info: some ContiguousBytes = Data(),
        length: Int = 32
    ) throws -> SecretBytes {
        try Engine.borrow(ikm) { i, ni in
            try Engine.borrow(salt) { s, ns in
                try Engine.borrow(info) { f, nf in
                    try Engine.secret { cipherbird_hkdf_derive(i, ni, s, ns, f, nf, length, $0) }
                }
            }
        }
    }

    /// The HKDF-SHA-256 extract step: a 32-byte pseudorandom key from `ikm`.
    ///
    /// - Parameters:
    ///   - ikm: The input key material.
    ///   - salt: An optional salt; empty uses the RFC's all-zero salt.
    /// - Returns: The 32-byte pseudorandom key, input to ``hkdfExpand(_:info:length:)``.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func hkdfExtract(_ ikm: some ContiguousBytes, salt: some ContiguousBytes = Data()) throws -> SecretBytes {
        try Engine.borrow(ikm) { i, ni in
            try Engine.borrow(salt) { s, ns in try Engine.secret { cipherbird_hkdf_extract(s, ns, i, ni, $0) } }
        }
    }

    /// The HKDF-SHA-256 expand step: `length` bytes from a pseudorandom key,
    /// bound to `info`.
    ///
    /// - Parameters:
    ///   - prk: A pseudorandom key of at least 32 bytes, such as the output
    ///     of ``hkdfExtract(_:salt:)``.
    ///   - info: What the key is for.
    ///   - length: The key length in bytes, at most 8160; 32 by default.
    /// - Returns: The derived key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   short key or an out-of-range length.
    public static func hkdfExpand(_ prk: some ContiguousBytes, info: some ContiguousBytes = Data(), length: Int = 32) throws -> SecretBytes {
        try Engine.borrow(prk) { p, np in
            try Engine.borrow(info) { f, nf in try Engine.secret { cipherbird_hkdf_expand(p, np, f, nf, length, $0) } }
        }
    }
}
