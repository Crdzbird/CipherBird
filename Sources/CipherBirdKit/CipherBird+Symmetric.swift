import CipherBird
import Foundation

extension CipherBird {
    /// A fresh random 32-byte key for the AEAD functions.
    ///
    /// - Returns: The key.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func symKeygen() throws -> SecretBytes {
        try Engine.secret { cipherbird_sym_keygen($0) }
    }

    /// Encrypts and authenticates with XChaCha20-Poly1305. The 24-byte nonce
    /// is random and travels in the output, so one key can seal any number
    /// of messages. The recommended AEAD.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - key: A 32-byte key, such as one from ``symKeygen()``.
    ///   - aad: Data bound to the ciphertext but not encrypted, such as a
    ///     header or a record id; decryption needs the same bytes. Empty by
    ///     default.
    /// - Returns: nonce (24 bytes), ciphertext and tag (16 bytes).
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key that is not 32 bytes.
    public static func xchacha20Encrypt(
        _ plaintext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(plaintext, key, aad, cipherbird_xchacha20_encrypt)
    }

    /// Decrypts the output of ``xchacha20Encrypt(_:key:aad:)``.
    ///
    /// - Parameters:
    ///   - ciphertext: nonce, ciphertext and tag, as sealed.
    ///   - key: The 32-byte key it was sealed with.
    ///   - aad: The same associated data it was sealed with.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` for a
    ///   wrong key, wrong `aad` or altered ciphertext, and
    ///   ``CipherBirdStatus/argument`` for a malformed key.
    public static func xchacha20Decrypt(
        _ ciphertext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(ciphertext, key, aad, cipherbird_xchacha20_decrypt)
    }

    /// Whether AES-256-GCM is usable here: the engine needs the CPU's AES
    /// instructions, which every Apple silicon device has.
    public static var aes256gcmAvailable: Bool {
        Engine.startup == nil && cipherbird_aes256gcm_available() != 0
    }

    /// Encrypts and authenticates with AES-256-GCM. The 12-byte nonce is
    /// random and travels in the output; keep a key under about 2^32
    /// messages. Prefer ``xchacha20Encrypt(_:key:aad:)`` unless AES-GCM is
    /// required.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - key: A 32-byte key.
    ///   - aad: Associated data bound to the ciphertext; empty by default.
    /// - Returns: nonce (12 bytes), ciphertext and tag (16 bytes).
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key that is not 32 bytes, ``CipherBirdStatus/unavailable`` when
    ///   ``aes256gcmAvailable`` is false.
    public static func aes256gcmEncrypt(
        _ plaintext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(plaintext, key, aad, cipherbird_aes256gcm_encrypt)
    }

    /// Decrypts the output of ``aes256gcmEncrypt(_:key:aad:)``.
    ///
    /// - Parameters:
    ///   - ciphertext: nonce, ciphertext and tag, as sealed.
    ///   - key: The 32-byte key it was sealed with.
    ///   - aad: The same associated data it was sealed with.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` for a
    ///   wrong key, wrong `aad` or altered ciphertext.
    public static func aes256gcmDecrypt(
        _ ciphertext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(ciphertext, key, aad, cipherbird_aes256gcm_decrypt)
    }

    /// Encrypts with a key-committing AEAD: the ciphertext opens under
    /// exactly one key, which closes the partitioning-oracle attacks plain
    /// AEADs allow when keys come from passwords or several recipients.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - key: A 32-byte key.
    ///   - aad: Associated data bound to the ciphertext; empty by default.
    /// - Returns: commitment (32 bytes), nonce, ciphertext and tag.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key that is not 32 bytes.
    public static func committingEncrypt(
        _ plaintext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(plaintext, key, aad, cipherbird_committing_encrypt)
    }

    /// Decrypts the output of ``committingEncrypt(_:key:aad:)``.
    ///
    /// - Parameters:
    ///   - ciphertext: The sealed bytes.
    ///   - key: The 32-byte key it was sealed with.
    ///   - aad: The same associated data it was sealed with.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` when the
    ///   commitment or the tag does not match.
    public static func committingDecrypt(
        _ ciphertext: some ContiguousBytes,
        key: some ContiguousBytes,
        aad: some ContiguousBytes = Data()
    ) throws -> Data {
        try call(ciphertext, key, aad, cipherbird_committing_decrypt)
    }
}
