import CipherBird
import Foundation

extension CipherBird {
    /// A fresh X25519 key-agreement key pair (RFC 7748).
    ///
    /// - Returns: A 32-byte public key and a 32-byte secret key.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func x25519Keygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_x25519_keygen($0) }
    }

    /// The X25519 shared secret of your secret key and their public key;
    /// both sides compute the same 32 bytes. Pass it through
    /// ``hkdfDerive(_:salt:info:length:)`` before using it as a key.
    ///
    /// - Parameters:
    ///   - secretKey: Your 32-byte secret key.
    ///   - publicKey: Their 32-byte public key.
    /// - Returns: The 32-byte shared secret.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size, or a failure for a low-order public key.
    public static func x25519SharedSecret(secretKey: some ContiguousBytes, publicKey: some ContiguousBytes) throws -> SecretBytes {
        try Engine.borrow(secretKey) { s, ns in
            try Engine.borrow(publicKey) { p, np in try Engine.secret { cipherbird_x25519_shared_secret(s, ns, p, np, $0) } }
        }
    }

    /// A fresh key pair for ``boxEncrypt(_:recipientPublicKey:senderSecretKey:)``
    /// (X25519).
    ///
    /// - Returns: A 32-byte public key and a 32-byte secret key.
    /// - Throws: ``CipherBirdError`` if the engine cannot start.
    public static func boxKeygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_box_keygen($0) }
    }

    /// Encrypts from one key holder to another (libsodium `crypto_box`):
    /// the recipient learns that the holder of the sender's key wrote it.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - recipientPublicKey: The recipient's 32-byte box public key.
    ///   - senderSecretKey: Your 32-byte box secret key.
    /// - Returns: nonce, ciphertext and tag.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func boxEncrypt(
        _ plaintext: some ContiguousBytes,
        recipientPublicKey: some ContiguousBytes,
        senderSecretKey: some ContiguousBytes
    ) throws -> Data {
        try call(plaintext, recipientPublicKey, senderSecretKey, cipherbird_box_encrypt)
    }

    /// Decrypts the output of ``boxEncrypt(_:recipientPublicKey:senderSecretKey:)``.
    ///
    /// - Parameters:
    ///   - ciphertext: The sealed bytes.
    ///   - senderPublicKey: The sender's 32-byte box public key.
    ///   - recipientSecretKey: Your 32-byte box secret key.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` for the
    ///   wrong keys or altered ciphertext.
    public static func boxDecrypt(
        _ ciphertext: some ContiguousBytes,
        senderPublicKey: some ContiguousBytes,
        recipientSecretKey: some ContiguousBytes
    ) throws -> Data {
        try call(ciphertext, senderPublicKey, recipientSecretKey, cipherbird_box_decrypt)
    }

    /// Encrypts to a public key anonymously (libsodium sealed box): anyone
    /// can write, only the key holder can read, and the sender is unknown.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - recipientPublicKey: The recipient's 32-byte box public key.
    /// - Returns: An ephemeral public key, ciphertext and tag.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func sealedboxEncrypt(_ plaintext: some ContiguousBytes, recipientPublicKey: some ContiguousBytes) throws -> Data {
        try call(plaintext, recipientPublicKey, cipherbird_sealedbox_encrypt)
    }

    /// Decrypts the output of ``sealedboxEncrypt(_:recipientPublicKey:)``.
    ///
    /// - Parameters:
    ///   - ciphertext: The sealed bytes.
    ///   - recipientPublicKey: Your 32-byte box public key.
    ///   - recipientSecretKey: Your 32-byte box secret key.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/verify`` for the
    ///   wrong key pair or altered ciphertext.
    public static func sealedboxDecrypt(
        _ ciphertext: some ContiguousBytes,
        recipientPublicKey: some ContiguousBytes,
        recipientSecretKey: some ContiguousBytes
    ) throws -> Data {
        try call(ciphertext, recipientPublicKey, recipientSecretKey, cipherbird_sealedbox_decrypt)
    }
}
