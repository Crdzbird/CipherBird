import CipherBird
import Foundation

extension CipherBirdRecipe {
    private static let fecMagic = Data("CLFC".utf8)

    /// Protects a plaintext: sign (if configured), encrypt with every layer,
    /// then add error correction (if configured).
    ///
    /// - Parameter plaintext: The bytes to protect.
    /// - Returns: The envelope.
    /// - Throws: ``CipherBirdError`` with ``CipherBirdStatus/state`` when no
    ///   key is set, or the error of a failing part.
    public func seal(_ plaintext: Data) throws -> Data {
        let source = try requireSource()
        let salt = try CipherBird.randomBytes(RecipeHeader.saltLength)
        let header = RecipeHeader(
            sourceId: source.id,
            signatureId: signer?.id ?? SignatureAlgorithm.none.rawValue,
            layerIds: layers.map(\.id),
            salt: salt,
            argon2Ops: argon2Ops,
            argon2Memory: argon2Memory
        )
        let root = try rootKey(source, header)
        var body = plaintext
        if let signer {
            let signature = try signer.sign(plaintext)
            body = bigEndian32(UInt32(signature.count)) + signature + plaintext
        }
        for (index, layer) in layers.enumerated() {
            body = try layer.seal(key: layerKey(root, header, index, layer), aad: header.bytes, plaintext: body)
        }
        return try wrapFec(header.bytes + body)
    }

    /// Recovers the plaintext of an envelope from any CipherBird binding,
    /// checking its signature when it has one.
    ///
    /// - Parameter envelope: The output of ``seal(_:)``.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError``: ``CipherBirdStatus/verify`` for a wrong
    ///   key, an altered byte or a bad signature, ``CipherBirdStatus/format``
    ///   for a malformed envelope, ``CipherBirdStatus/state`` for a signed
    ///   envelope without a verifier or a key source other than the
    ///   envelope's, ``CipherBirdStatus/unavailable`` for an unregistered
    ///   layer.
    public func open(_ envelope: Data) throws -> Data {
        let source = try requireSource()
        let inner = try unwrapFec(Data(envelope))
        let header = try RecipeHeader(parsing: inner)
        guard header.sourceId == source.id else {
            throw CipherBirdError(
                status: .state,
                message: "envelope was sealed with key source id \(header.sourceId), this recipe uses \(source.label) (id \(source.id))"
            )
        }
        let opened = try header.layerIds.map(LayerRegistry.shared.resolve)
        let root = try rootKey(source, header)
        var body = inner.subdata(in: header.bytes.count..<inner.count)
        for index in opened.indices.reversed() {
            body = try opened[index].open(key: layerKey(root, header, index, opened[index]), aad: header.bytes, ciphertext: body)
        }
        if header.signatureId == SignatureAlgorithm.none.rawValue {
            return body
        }
        return try checkSignature(body, header.signatureId)
    }

    /// Seals and hides the envelope in a media carrier file. Concealment is
    /// defence in depth; the encryption is the security boundary.
    ///
    /// - Parameters:
    ///   - plaintext: The bytes to protect.
    ///   - coverPath: A cover image or audio file with enough capacity.
    ///   - outputPath: Where to write the carrier.
    /// - Throws: ``CipherBirdError`` from sealing or embedding, such as
    ///   ``CipherBirdStatus/io`` or ``CipherBirdStatus/limit``.
    public func sealIntoCarrier(_ plaintext: Data, coverPath: String, outputPath: String) throws {
        let envelope = try seal(plaintext)
        try Engine.cString(Data(coverPath.utf8), "cover path") { cover in
            try Engine.cString(Data(outputPath.utf8), "output path") { output in
                try Engine.borrow(envelope) { e, n in try Engine.check(cipherbird_stego_embed(cover, e, n, output)) }
            }
        }
    }

    /// Extracts and opens an envelope written by
    /// ``sealIntoCarrier(_:coverPath:outputPath:)``.
    ///
    /// - Parameter carrierPath: The carrier file.
    /// - Returns: The plaintext.
    /// - Throws: ``CipherBirdError`` from extracting or ``open(_:)``.
    public func openFromCarrier(_ carrierPath: String) throws -> Data {
        let envelope = try Engine.cString(Data(carrierPath.utf8), "carrier path") { path in
            try Engine.data { cipherbird_stego_extract(path, $0) }
        }
        return try open(envelope)
    }

    private func requireSource() throws -> any KeySource {
        guard let source else {
            throw CipherBirdError(status: .state, message: "no key set; call withKey, withPassphrase, withKeyFile or withKeySource")
        }
        return source
    }

    private func rootKey(_ source: any KeySource, _ header: RecipeHeader) throws -> SecretBytes {
        let root = try source.deriveRoot(salt: header.salt, argon2Ops: header.argon2Ops, argon2Memory: header.argon2Memory)
        guard root.count == 32 else {
            throw CipherBirdError(status: .argument, message: "key source \(source.label) gave \(root.count) bytes; the root key must be 32")
        }
        return root
    }

    private func layerKey(_ root: SecretBytes, _ header: RecipeHeader, _ index: Int, _ layer: any ProtectionLayer) throws -> SecretBytes {
        try CipherBird.hkdfDerive(root, salt: header.salt, info: Data("cryptolib/recipe/v1/layer\(index)/\(layer.wireName)".utf8))
    }

    private func checkSignature(_ body: Data, _ signatureId: UInt8) throws -> Data {
        guard body.count >= 4 else {
            throw CipherBirdError(status: .format, message: "malformed signed payload")
        }
        let length = Int(readBigEndian32(body, at: 0))
        guard body.count >= 4 + length else {
            throw CipherBirdError(status: .format, message: "malformed signed payload")
        }
        let signature = body.subdata(in: 4..<4 + length)
        let plaintext = body.subdata(in: 4 + length..<body.count)
        let scheme = try verifyingScheme(signatureId)
        guard scheme.id == signatureId else {
            throw CipherBirdError(status: .state, message: "envelope was signed with scheme id \(signatureId), the verifier is \(scheme.label) (id \(scheme.id))")
        }
        guard scheme.verify(plaintext, signature: signature) else {
            throw CipherBirdError(status: .verify, message: "recipe signature verification failed")
        }
        return plaintext
    }

    private func verifyingScheme(_ signatureId: UInt8) throws -> any SignatureScheme {
        if let verifier {
            return verifier
        }
        guard let verifierKey else {
            throw CipherBirdError(status: .state, message: "envelope is signed but no verifier is set; call verifiedBy or verifiedWith")
        }
        switch SignatureAlgorithm(rawValue: signatureId) {
        case .ed25519: return Ed25519Signature(publicKey: verifierKey)
        case .hybrid: return HybridSignature(publicKey: verifierKey)
        default:
            throw CipherBirdError(status: .state, message: "envelope was signed with custom scheme id \(signatureId); supply it with verifiedWith")
        }
    }

    private func wrapFec(_ envelope: Data) throws -> Data {
        if fec == .none {
            return envelope
        }
        let encoded = try Engine.borrow(envelope) { e, n in try Engine.data { cipherbird_fec_encode(e, n, fec.rawValue, $0) } }
        return Self.fecMagic + Data([UInt8(fec.rawValue)]) + bigEndian32(UInt32(envelope.count)) + encoded
    }

    private func unwrapFec(_ data: Data) throws -> Data {
        guard data.count >= 9, data.prefix(4) == Self.fecMagic else {
            return data
        }
        let scheme = Int32(data[4])
        let length = Int(readBigEndian32(data, at: 5))
        let rest = data.subdata(in: 9..<data.count)
        return try Engine.borrow(rest) { r, n in try Engine.data { cipherbird_fec_decode(r, n, scheme, length, $0) } }
    }
}
