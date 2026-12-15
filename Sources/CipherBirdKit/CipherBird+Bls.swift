import CipherBird
import Foundation

extension CipherBird {
    /// A fresh BLS12-381 key pair (basic scheme, minimal-pubkey-size).
    ///
    /// - Returns: A 48-byte public key and a 32-byte secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/unavailable`` if
    ///   the engine lacks ``EngineFeature/bls``.
    public static func blsKeygen() throws -> KeyPair {
        try Engine.keyPair { cipherbird_bls_keygen($0) }
    }

    /// The BLS key pair of input key material: the same material always
    /// gives the same keys.
    ///
    /// - Parameter ikm: At least 32 secret random bytes.
    /// - Returns: A 48-byte public key and a 32-byte secret key.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for
    ///   fewer than 32 bytes.
    public static func blsKeygenFromIkm(_ ikm: some ContiguousBytes) throws -> KeyPair {
        try Engine.borrow(ikm) { i, n in try Engine.keyPair { cipherbird_bls_keygen_from_ikm(i, n, $0) } }
    }

    /// Signs a message with BLS.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - secretKey: The 32-byte secret key.
    /// - Returns: The 96-byte signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for a
    ///   key of the wrong size.
    public static func blsSign(_ message: some ContiguousBytes, secretKey: some ContiguousBytes) throws -> Data {
        try call(message, secretKey, cipherbird_bls_sign)
    }

    /// Checks a BLS signature.
    ///
    /// - Parameters:
    ///   - message: The signed bytes.
    ///   - signature: The 96-byte signature.
    ///   - publicKey: The signer's 48-byte public key.
    /// - Returns: `true` if the signature is valid, `false` if not.
    /// - Throws: ``CipherBirdError`` for a malformed argument.
    public static func blsVerify(_ message: some ContiguousBytes, signature: some ContiguousBytes, publicKey: some ContiguousBytes) throws -> Bool {
        try check(message, signature, publicKey, cipherbird_bls_verify)
    }

    /// Combines BLS signatures into one 96-byte signature that
    /// ``blsAggregateVerify(messages:publicKeys:signature:)`` checks at once.
    ///
    /// - Parameter signatures: One or more 96-byte signatures.
    /// - Returns: The 96-byte aggregate signature.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` for an
    ///   empty list or a malformed signature.
    public static func blsAggregate(_ signatures: [Data]) throws -> Data {
        try Engine.borrowList(signatures) { pointers, lengths in
            try Engine.data { cipherbird_bls_aggregate(pointers, lengths, signatures.count, $0) }
        }
    }

    /// Checks an aggregate signature over messages each signed by its own
    /// key. The messages must be distinct (the basic scheme).
    ///
    /// - Parameters:
    ///   - messages: The signed messages, in the same order as the keys.
    ///   - publicKeys: The 48-byte public key of each message's signer.
    ///   - signature: The aggregate from ``blsAggregate(_:)``.
    /// - Returns: `true` if every signature in the aggregate is valid,
    ///   `false` if not.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/argument`` when
    ///   the lists differ in length or are empty.
    public static func blsAggregateVerify(messages: [Data], publicKeys: [Data], signature: some ContiguousBytes) throws -> Bool {
        guard messages.count == publicKeys.count else {
            throw CipherBirdError(status: .argument, message: "\(messages.count) messages but \(publicKeys.count) public keys")
        }
        try Engine.ready()
        return try Engine.borrowList(messages) { m, nm in
            try Engine.borrowList(publicKeys) { k, nk in
                try Engine.borrow(signature) { s, ns in
                    try Engine.verified(cipherbird_bls_aggregate_verify(m, nm, k, nk, messages.count, s, ns))
                }
            }
        }
    }
}
