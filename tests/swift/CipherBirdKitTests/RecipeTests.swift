import CipherBirdKit
import XCTest

final class RecipeTests: XCTestCase {
    let secret = Data("the treaty text nobody may read".utf8)
    let cheap = 8 * 1024 * 1024

    func testProfilesMoveTogether() {
        XCTAssertEqual(SecurityProfile.maximum.mlKem, .level1024)
        XCTAssertEqual(SecurityProfile.maximum.mlDsa, .level87)
        XCTAssertEqual(SecurityProfile.maximum.slhDsaHash, .shake)
        XCTAssertEqual(SecurityProfile.maximum.cascade.map(\.id), [1, 2, 3])
        XCTAssertLessThan(SecurityProfile.balanced.argon2Memory, SecurityProfile.maximum.argon2Memory)
    }

    func testRawKeyPassphraseAndMolecular() throws {
        let key = try CipherBird.symKeygen()
        let recipe = try CipherBird.recipe(.high).withKey(key)
        XCTAssertEqual(try recipe.open(recipe.seal(secret)), secret)

        let passphrase = CipherBird.maximumSecurity().withPassphrase("correct horse battery staple").argon2Cost(ops: 1, memoryBytes: cheap)
        XCTAssertEqual(try passphrase.open(passphrase.seal(secret)), secret)

        let molecular = try CipherBird.recipe().withKey(key).withLayers([.molecular])
        XCTAssertEqual(try molecular.open(molecular.seal(secret)), secret)
        XCTAssertEqual(status { _ = try CipherBird.recipe().withKey(Data(count: 31)) }, CipherBirdStatus.argument.rawValue)
    }

    func testTamperWrongKeyAndSignatures() throws {
        let key = try CipherBird.symKeygen()
        let recipe = try CipherBird.recipe(.high).withKey(key)
        var envelope = try recipe.seal(secret)
        envelope[envelope.count - 1] ^= 1
        XCTAssertEqual(status { _ = try recipe.open(envelope) }, CipherBirdStatus.verify.rawValue)
        var header = try recipe.seal(secret)
        header[7] = 1
        XCTAssertNotNil(status { _ = try recipe.open(header) })
        let other = try CipherBird.recipe(.high).withKey(CipherBird.symKeygen())
        XCTAssertEqual(status { _ = try other.open(recipe.seal(self.secret)) }, CipherBirdStatus.verify.rawValue)

        let signer = try CipherBird.ed25519Keygen()
        let signed = try CipherBird.recipe(.high).withKey(key).signedBy(signer.secretKey).verifiedBy(signer.publicKey)
        let sealed = try signed.seal(secret)
        XCTAssertEqual(try signed.open(sealed), secret)
        let impostor = try CipherBird.ed25519Keygen()
        XCTAssertEqual(status { _ = try CipherBird.recipe(.high).withKey(key).verifiedBy(impostor.publicKey).open(sealed) }, CipherBirdStatus.verify.rawValue)
        XCTAssertEqual(status { _ = try CipherBird.recipe(.high).withKey(key).open(sealed) }, CipherBirdStatus.state.rawValue)

        let hybrid = try CipherBird.hybridSigKeygen()
        let hybridRecipe = try CipherBird.recipe().withKey(key).signedBy(hybrid.secretKey, algorithm: .hybrid).verifiedBy(hybrid.publicKey)
        XCTAssertEqual(try hybridRecipe.open(hybridRecipe.seal(secret)), secret)
    }

    func testFecCorrectsAFlippedBit() throws {
        let recipe = try CipherBird.recipe().withKey(CipherBird.symKeygen()).withFec(.repetition3)
        var envelope = try recipe.seal(secret)
        envelope[envelope.count / 2] ^= 1
        XCTAssertEqual(try recipe.open(envelope), secret)
    }

    func testKeyFileKeyBytesAndCarrier() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cipherbirdkit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let media = noisePpm(96, 96, seed: 0x5EED)
        let keyFile = dir.appendingPathComponent("key.ppm")
        try media.write(to: keyFile)
        let byFile = try CipherBird.recipe().withKeyFile(keyFile.path).seal(secret)
        XCTAssertEqual(try CipherBird.recipe().withKeyFile(keyFile.path).open(byFile), secret)
        let byBytes = try CipherBird.recipe().withKeyBytes(media).seal(secret)
        XCTAssertEqual(try CipherBird.recipe().withKeyBytes(media).open(byBytes), secret)

        let cover = dir.appendingPathComponent("cover.ppm")
        let carrier = dir.appendingPathComponent("carrier.ppm")
        try noisePpm(256, 256, seed: 0x0FF1CE).write(to: cover)
        let recipe = CipherBird.maximumSecurity().withPassphrase("a long passphrase").argon2Cost(ops: 1, memoryBytes: cheap)
        try recipe.sealIntoCarrier(secret, coverPath: cover.path, outputPath: carrier.path)
        XCTAssertEqual(try recipe.openFromCarrier(carrier.path), secret)
    }

    func testCustomPartsAndReservedIds() throws {
        let key = try CipherBird.symKeygen()
        try CipherBirdRecipe.register(layer: TwiceLayer())
        let envelope = try CipherBird.recipe().withKey(key).withLayers([TwiceLayer(), .committing]).seal(secret)
        XCTAssertEqual(try CipherBird.recipe().withKey(key).open(envelope), secret)

        XCTAssertEqual(status { try CipherBirdRecipe.register(layer: Impostor()) }, CipherBirdStatus.argument.rawValue)
        XCTAssertEqual(status { _ = try CipherBird.recipe().addLayer(Impostor()) }, CipherBirdStatus.argument.rawValue)
        XCTAssertEqual(
            status { try CipherBirdRecipe.register(layer: CascadeLayer(id: 230, wireName: "other", layers: [.aes256Gcm])) },
            CipherBirdStatus.argument.rawValue
        )
        let unknown = try CipherBird.recipe().withKey(key).withLayers([CascadeLayer(id: 240, wireName: "unregistered", layers: [.aes256Gcm])]).seal(secret)
        XCTAssertEqual(status { _ = try CipherBird.recipe().withKey(key).open(unknown) }, CipherBirdStatus.unavailable.rawValue)
        XCTAssertTrue(try CipherBird.recipe().withKey(key).withLayers([TwiceLayer()]).describe().contains("twice"))
    }

    func testOpensEnvelopesSealedByNode() throws {
        let base = try XCTUnwrap(Bundle.module.url(forResource: "Fixtures/recipes", withExtension: nil))
        let key = Data(hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        let signer = try CipherBird.ed25519KeygenFromSeed(Data(hex: "d463cb8e5a1b8f2e6c4a90f37d215e08b9c6a4713f2085dcae6b19347c50f2a6"))
        let recipes: [(String, CipherBirdRecipe)] = [
            ("balanced", try CipherBird.recipe().withKey(key)),
            ("maximum", try CipherBird.recipe(.maximum).withKey(key)),
            ("signed", try CipherBird.recipe(.high).withKey(key).verifiedBy(signer.publicKey)),
            ("passphrase", CipherBird.recipe().withPassphrase("interop passphrase")),
            ("fec", try CipherBird.recipe().withKey(key)),
        ]
        for (name, recipe) in recipes {
            let envelope = try Data(contentsOf: base.appendingPathComponent("\(name).bin"))
            XCTAssertEqual(try recipe.open(envelope.dropFirst(0)), Data("cross-language recipe envelope".utf8), name)
        }
    }

    private func noisePpm(_ width: Int, _ height: Int, seed: UInt32) -> Data {
        var out = Data("P6\n\(width) \(height)\n255\n".utf8)
        var state = seed
        for _ in 0..<(width * height * 3) {
            state ^= state << 13
            state ^= state >> 17
            state ^= state << 5
            out.append(UInt8(state & 0xFF))
        }
        return out
    }
}

/// A custom layer: XChaCha20-Poly1305 applied twice under two sub-keys.
final class TwiceLayer: CascadeLayer, @unchecked Sendable {
    init() {
        super.init(id: 230, wireName: "twice", layers: [.xchacha20Poly1305, .xchacha20Poly1305])
    }
}

/// A custom layer that claims a reserved id.
struct Impostor: ProtectionLayer {
    var id: UInt8 { 3 }
    var wireName: String { "committing" }
    func seal(key: SecretBytes, aad: Data, plaintext: Data) throws -> Data { plaintext }
    func open(key: SecretBytes, aad: Data, ciphertext: Data) throws -> Data { ciphertext }
}
