import Foundation

/// The result of a KEM encapsulation: the ciphertext to send to the key
/// owner and the shared secret both sides now hold.
///
/// The owner of the secret key recovers ``sharedSecret`` from ``ciphertext``
/// with the matching `...Decapsulate` function. Use the shared secret as a
/// key (directly with an AEAD, or through ``CipherBird/hkdfDerive(_:salt:info:length:)``),
/// never as a message.
public struct Encapsulation: Sendable {
    /// The KEM ciphertext; send it to the owner of the secret key.
    public let ciphertext: Data

    /// The 32-byte shared secret; wiped when released.
    public let sharedSecret: SecretBytes
}
