import CipherBird
import Foundation

extension CipherBird {
    /// The default Argon2id iteration count (`ops`): 2 passes over memory.
    public static let argon2idDefaultOps: UInt64 = 2

    /// The default Argon2id memory (`mem`): 64 MiB, about 0.1 s on a recent
    /// Mac and several times that on a phone.
    public static let argon2idDefaultMem = 64 * 1024 * 1024

    /// Hashes a password for storage with Argon2id, returning a PHC string
    /// such as `$argon2id$v=19$m=65536,t=2,p=1$...` that records the salt
    /// and the cost, so ``argon2idVerifyStr(_:phc:)-(String,_)`` needs nothing else.
    ///
    /// The cost is what an attacker pays per guess. `mem` is the memory each
    /// attempt fills (memory is what makes guessing on GPUs expensive);
    /// `ops` is how many passes are made over it. Raise `mem` first, as far
    /// as your slowest device allows within an acceptable delay.
    ///
    /// - Parameters:
    ///   - password: The password, as UTF-8 text without NUL characters.
    ///   - ops: Passes over memory, at least 1; 2 by default.
    ///   - mem: Memory in bytes, at least 8 KiB; 64 MiB by default.
    /// - Returns: The PHC string to store.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   cost out of range or a password with a NUL character.
    public static func argon2idHashStr(_ password: String, ops: UInt64 = argon2idDefaultOps, mem: Int = argon2idDefaultMem) throws -> String {
        try withPasswordBytes(password) { try argon2idHashStr($0, ops: ops, mem: mem) }
    }

    /// Hashes a password given as bytes, which the caller can wipe
    /// afterwards; otherwise the same as ``argon2idHashStr(_:ops:mem:)-(String,_,_)``.
    ///
    /// - Parameters:
    ///   - password: The password bytes, without NUL bytes.
    ///   - ops: Passes over memory, at least 1; 2 by default.
    ///   - mem: Memory in bytes, at least 8 KiB; 64 MiB by default.
    /// - Returns: The PHC string to store.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   cost out of range or a password with a NUL byte.
    public static func argon2idHashStr(_ password: some ContiguousBytes, ops: UInt64 = argon2idDefaultOps, mem: Int = argon2idDefaultMem) throws -> String {
        let phc = try Engine.cString(password, "password") { p in
            try Engine.data { cipherbird_argon2id_hash_str(p, ops, mem, $0) }
        }
        return String(decoding: phc, as: UTF8.self)
    }

    /// Checks a password against a PHC string from ``argon2idHashStr(_:ops:mem:)-(String,_,_)``,
    /// with the cost recorded in the string.
    ///
    /// - Parameters:
    ///   - password: The password to check.
    ///   - phc: The stored PHC string.
    /// - Returns: `true` if the password matches, `false` if it does not or
    ///   the string is not a valid Argon2id PHC string.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` if
    ///   either argument has a NUL character.
    public static func argon2idVerifyStr(_ password: String, phc: String) throws -> Bool {
        try withPasswordBytes(password) { try argon2idVerifyStr($0, phc: phc) }
    }

    /// Checks a password given as bytes against a PHC string; otherwise the
    /// same as ``argon2idVerifyStr(_:phc:)-(String,_)``.
    ///
    /// - Parameters:
    ///   - password: The password bytes to check.
    ///   - phc: The stored PHC string.
    /// - Returns: `true` if the password matches, `false` if not.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` if
    ///   either argument has a NUL byte.
    public static func argon2idVerifyStr(_ password: some ContiguousBytes, phc: String) throws -> Bool {
        try Engine.ready()
        return try Engine.cString(password, "password") { p in
            try Engine.cString(Data(phc.utf8), "PHC string") { h in
                try Engine.verified(cipherbird_argon2id_verify_str(p, h))
            }
        }
    }

    /// Derives a key from a password and a salt with Argon2id, for example
    /// to encrypt a file under a passphrase. The same password, salt and
    /// cost always give the same key; store the salt (and the cost) with the
    /// ciphertext.
    ///
    /// - Parameters:
    ///   - password: The password, as UTF-8 text without NUL characters.
    ///   - salt: 16 random bytes, fresh for each password; see
    ///     ``randomBytes(_:)``.
    ///   - length: The key length in bytes; 32 by default.
    ///   - ops: Passes over memory, at least 1; 2 by default.
    ///   - mem: Memory in bytes, at least 8 KiB; 64 MiB by default.
    /// - Returns: The derived key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   salt that is not 16 bytes, a cost out of range or a NUL character.
    public static func argon2idDerive(
        _ password: String,
        salt: some ContiguousBytes,
        length: Int = 32,
        ops: UInt64 = argon2idDefaultOps,
        mem: Int = argon2idDefaultMem
    ) throws -> SecretBytes {
        try withPasswordBytes(password) { try argon2idDerive($0, salt: salt, length: length, ops: ops, mem: mem) }
    }

    /// Derives a key from a password given as bytes; otherwise the same as
    /// ``argon2idDerive(_:salt:length:ops:mem:)-(String,_,_,_,_)``.
    ///
    /// - Parameters:
    ///   - password: The password bytes, without NUL bytes.
    ///   - salt: 16 random bytes, fresh for each password.
    ///   - length: The key length in bytes; 32 by default.
    ///   - ops: Passes over memory, at least 1; 2 by default.
    ///   - mem: Memory in bytes, at least 8 KiB; 64 MiB by default.
    /// - Returns: The derived key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   salt that is not 16 bytes, a cost out of range or a NUL byte.
    public static func argon2idDerive(
        _ password: some ContiguousBytes,
        salt: some ContiguousBytes,
        length: Int = 32,
        ops: UInt64 = argon2idDefaultOps,
        mem: Int = argon2idDefaultMem
    ) throws -> SecretBytes {
        try Engine.cString(password, "password") { p in
            try Engine.borrow(salt) { s, n in
                try Engine.secret { cipherbird_argon2id_derive(p, s, n, length, ops, mem, $0) }
            }
        }
    }

    /// Calls body with the UTF-8 bytes of a password, wiped afterwards.
    private static func withPasswordBytes<R>(_ password: String, _ body: ([UInt8]) throws -> R) rethrows -> R {
        var bytes = Array(password.utf8)
        defer {
            bytes.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
        }
        return try body(bytes)
    }
}
