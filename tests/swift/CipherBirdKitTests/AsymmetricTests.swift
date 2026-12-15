import CipherBirdKit
import XCTest

final class AsymmetricTests: XCTestCase {
    let message = Data("signed and sealed".utf8)

    func testEd25519Rfc8032Case1() throws {
        let seed = Data(hex: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        let pair = try CipherBird.ed25519KeygenFromSeed(seed)
        XCTAssertEqual(pair.publicKey.hex, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        XCTAssertEqual(pair.secretKey.count, 64)
        let signature = try CipherBird.ed25519Sign(Data(), secretKey: pair.secretKey)
        XCTAssertEqual(
            signature.hex,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        XCTAssertTrue(try CipherBird.ed25519Verify(Data(), signature: signature, publicKey: pair.publicKey))
        XCTAssertFalse(try CipherBird.ed25519Verify(message, signature: signature, publicKey: pair.publicKey))
        XCTAssertEqual(
            status { _ = try CipherBird.ed25519Verify(Data(), signature: signature, publicKey: pair.publicKey.prefix(31)) },
            CipherBirdStatus.argument.rawValue
        )
    }

    func testX25519AgreesOnBothSides() throws {
        let alice = try CipherBird.x25519Keygen()
        let bob = try CipherBird.x25519Keygen()
        let ab = try CipherBird.x25519SharedSecret(secretKey: alice.secretKey, publicKey: bob.publicKey)
        let ba = try CipherBird.x25519SharedSecret(secretKey: bob.secretKey, publicKey: alice.publicKey)
        XCTAssertEqual(ab.count, 32)
        XCTAssertEqual(ab.copyData(), ba.copyData())
    }

    func testBoxAndSealedBox() throws {
        let alice = try CipherBird.boxKeygen()
        let bob = try CipherBird.boxKeygen()
        let boxed = try CipherBird.boxEncrypt(message, recipientPublicKey: bob.publicKey, senderSecretKey: alice.secretKey)
        XCTAssertEqual(try CipherBird.boxDecrypt(boxed, senderPublicKey: alice.publicKey, recipientSecretKey: bob.secretKey), message)
        XCTAssertEqual(
            status { _ = try CipherBird.boxDecrypt(boxed, senderPublicKey: bob.publicKey, recipientSecretKey: bob.secretKey) },
            CipherBirdStatus.verify.rawValue
        )
        let sealed = try CipherBird.sealedboxEncrypt(message, recipientPublicKey: bob.publicKey)
        XCTAssertEqual(
            try CipherBird.sealedboxDecrypt(sealed, recipientPublicKey: bob.publicKey, recipientSecretKey: bob.secretKey),
            message
        )
    }

    func testBlsSignAggregateVerify() throws {
        let keys = try (0..<3).map { _ in try CipherBird.blsKeygen() }
        let messages = (0..<3).map { Data("vote \($0)".utf8) }
        let signatures = try zip(messages, keys).map { try CipherBird.blsSign($0, secretKey: $1.secretKey) }
        XCTAssertEqual(keys[0].publicKey.count, 48)
        XCTAssertEqual(signatures[0].count, 96)
        XCTAssertTrue(try CipherBird.blsVerify(messages[0], signature: signatures[0], publicKey: keys[0].publicKey))
        XCTAssertFalse(try CipherBird.blsVerify(messages[1], signature: signatures[0], publicKey: keys[0].publicKey))

        let aggregate = try CipherBird.blsAggregate(signatures)
        let publicKeys = keys.map(\.publicKey)
        XCTAssertTrue(try CipherBird.blsAggregateVerify(messages: messages, publicKeys: publicKeys, signature: aggregate))
        XCTAssertFalse(try CipherBird.blsAggregateVerify(messages: messages.reversed(), publicKeys: publicKeys, signature: aggregate))
        XCTAssertEqual(
            status { _ = try CipherBird.blsAggregateVerify(messages: messages, publicKeys: [], signature: aggregate) },
            CipherBirdStatus.argument.rawValue
        )

        let ikm = Data(repeating: 1, count: 32)
        XCTAssertEqual(try CipherBird.blsKeygenFromIkm(ikm).publicKey, try CipherBird.blsKeygenFromIkm(ikm).publicKey)
        XCTAssertEqual(status { _ = try CipherBird.blsKeygenFromIkm(Data(count: 31)) }, CipherBirdStatus.argument.rawValue)
    }
}
