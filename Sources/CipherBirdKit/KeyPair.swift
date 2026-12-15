import Foundation

/// A public key and its secret key, as every `...Keygen` function returns
/// them.
///
/// The layout of both keys is the algorithm's own (for the hybrids, the
/// classical part followed by the post-quantum part). Publish ``publicKey``;
/// keep ``secretKey``, which is wiped when released.
public struct KeyPair: Sendable {
    /// The public key; safe to share.
    public let publicKey: Data

    /// The secret key; wiped from memory when the last reference goes away.
    public let secretKey: SecretBytes

    /// A key pair from its two halves, for example keys loaded from storage.
    ///
    /// - Parameters:
    ///   - publicKey: The public key.
    ///   - secretKey: The matching secret key.
    public init(publicKey: Data, secretKey: SecretBytes) {
        self.publicKey = publicKey
        self.secretKey = secretKey
    }
}
