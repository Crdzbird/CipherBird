import CipherBirdKit
import Foundation
import XCTest

/// Every Swift snippet of Sources/CipherBirdKit/README.md, verbatim and in
/// order, each followed by checks of what it produced, so the README cannot
/// drift from the API. The manifest snippet and the bare import line are
/// checked by building the package itself.
final class ReadmeTests: XCTestCase {
    func testSnippet1() throws {

        let digest = try CipherBird.sha256(Data("abc".utf8))

        let key = try CipherBird.symKeygen()
        let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
        let opened = try CipherBird.xchacha20Decrypt(sealed, key: key)

        let signer = try CipherBird.hybridSigKeygen()
        let signature = try CipherBird.hybridSigSign(Data("release 2.0.0".utf8), secretKey: signer.secretKey)
        let valid = try CipherBird.hybridSigVerify(Data("release 2.0.0".utf8), signature: signature, publicKey: signer.publicKey)

        let bob = try CipherBird.hybridKemKeygen()
        let sent = try CipherBird.hybridKemEncapsulate(publicKey: bob.publicKey)
        let received = try CipherBird.hybridKemDecapsulate(ciphertext: sent.ciphertext, secretKey: bob.secretKey)
        let agreed = try CipherBird.secureEqual(received, sent.sharedSecret)
        XCTAssertEqual(digest.count, 32)
        XCTAssertEqual(opened, Data("hello".utf8))
        XCTAssertTrue(valid)
        XCTAssertTrue(agreed)
    }

    func testSnippet2() throws {
        let sha = try CipherBird.sha256(Data("abc".utf8))
        let blake = try CipherBird.blake3(Data("abc".utf8), length: 64)

        let macKey = try CipherBird.randomBytes(32)
        let mac = try CipherBird.hmacSha256(Data("message".utf8), key: macKey)
        let macValid = try CipherBird.hmacSha256Verify(Data("message".utf8), mac: mac, key: macKey)

        let inputKeyMaterial = try CipherBird.randomBytes(32)
        let sessionKey = try CipherBird.hkdfDerive(inputKeyMaterial, salt: Data(), info: Data("chat v1 send".utf8))
        XCTAssertEqual(sha.count, 32)
        XCTAssertEqual(blake.count, 64)
        XCTAssertTrue(macValid)
        XCTAssertEqual(sessionKey.count, 32)
    }

    func testSnippet3() throws {
        let key = try CipherBird.symKeygen()
        let header = Data("invoice 42".utf8)
        let ciphertext = try CipherBird.xchacha20Encrypt(Data("pay 10 EUR".utf8), key: key, aad: header)
        let plaintext = try CipherBird.xchacha20Decrypt(ciphertext, key: key, aad: header)
        XCTAssertEqual(plaintext, Data("pay 10 EUR".utf8))
    }

    func testSnippet4() throws {
        let streamKey = try CipherBird.symKeygen()
        let writer = try SecretStreamEncryptor(key: streamKey)
        let chunk1 = try writer.push(Data("first part, ".utf8))
        let chunk2 = try writer.finish(Data("last part".utf8))

        let reader = try SecretStreamDecryptor(key: streamKey, header: writer.header)
        let part1 = try reader.pull(chunk1)
        let part2 = try reader.pull(chunk2)
        let complete = part2.isFinal
        XCTAssertEqual(part1.plaintext + part2.plaintext, Data("first part, last part".utf8))
        XCTAssertTrue(complete)
    }

    func testSnippet5() throws {
        let phc = try CipherBird.argon2idHashStr("correct horse battery staple")
        let matches = try CipherBird.argon2idVerifyStr("correct horse battery staple", phc: phc)

        let salt = try CipherBird.randomBytes(16)
        let fileKey = try CipherBird.argon2idDerive("correct horse battery staple", salt: salt)
        XCTAssertTrue(matches)
        XCTAssertEqual(fileKey.count, 32)
    }

    func testSnippet6() throws {
        let ed = try CipherBird.ed25519Keygen()
        let edSignature = try CipherBird.ed25519Sign(Data("hello".utf8), secretKey: ed.secretKey)
        let edValid = try CipherBird.ed25519Verify(Data("hello".utf8), signature: edSignature, publicKey: ed.publicKey)

        let pq = try CipherBird.mlDsaKeygen(.level65)
        let pqSignature = try CipherBird.mlDsaSign(Data("hello".utf8), secretKey: pq.secretKey, level: .level65)
        let pqValid = try CipherBird.mlDsaVerify(Data("hello".utf8), signature: pqSignature, publicKey: pq.publicKey, level: .level65)
        XCTAssertTrue(edValid)
        XCTAssertTrue(pqValid)
    }

    func testSnippet7() throws {
        let alice = try CipherBird.x25519Keygen()
        let bob = try CipherBird.x25519Keygen()
        let aliceSide = try CipherBird.x25519SharedSecret(secretKey: alice.secretKey, publicKey: bob.publicKey)
        let bobSide = try CipherBird.x25519SharedSecret(secretKey: bob.secretKey, publicKey: alice.publicKey)
        let x25519Key = try CipherBird.hkdfDerive(aliceSide, info: Data("demo v1".utf8))
        XCTAssertTrue(try CipherBird.secureEqual(aliceSide, bobSide))
        XCTAssertEqual(x25519Key.count, 32)
    }

    func testSnippet8() throws {
        let recipient = try CipherBird.hybridKemKeygen()
        let encapsulation = try CipherBird.hybridKemEncapsulate(publicKey: recipient.publicKey)
        let recovered = try CipherBird.hybridKemDecapsulate(ciphertext: encapsulation.ciphertext, secretKey: recipient.secretKey)
        let messageKey = try CipherBird.hkdfDerive(recovered, info: Data("messages v1".utf8))

        let kem = try CipherBird.mlKemKeygen(.level1024)
        let toKem = try CipherBird.mlKemEncapsulate(publicKey: kem.publicKey, level: .level1024)
        let fromKem = try CipherBird.mlKemDecapsulate(ciphertext: toKem.ciphertext, secretKey: kem.secretKey, level: .level1024)
        XCTAssertEqual(messageKey.count, 32)
        XCTAssertTrue(try CipherBird.secureEqual(fromKem, toKem.sharedSecret))
    }

    func testSnippet9() throws {
        let voters = try (0..<3).map { _ in try CipherBird.blsKeygen() }
        let ballots = (0..<3).map { Data("ballot \($0)".utf8) }
        let votes = try zip(ballots, voters).map { try CipherBird.blsSign($0, secretKey: $1.secretKey) }
        let tally = try CipherBird.blsAggregate(votes)
        let allValid = try CipherBird.blsAggregateVerify(messages: ballots, publicKeys: voters.map(\.publicKey), signature: tally)
        XCTAssertTrue(allValid)
    }

    func testSnippet10() throws {
        let rootKey = try CipherBird.symKeygen()
        let author = try CipherBird.ed25519Keygen()
        let recipe = try CipherBird.recipe(.high)
            .withKey(rootKey)
            .signedBy(author.secretKey)
            .verifiedBy(author.publicKey)
        let envelope = try recipe.seal(Data("the treaty text".utf8))
        let treaty = try recipe.open(envelope)

        let byPassphrase = CipherBird.maximumSecurity().withPassphrase("a long passphrase")
        let locked = try byPassphrase.seal(Data("diary".utf8))
        XCTAssertEqual(treaty, Data("the treaty text".utf8))
        XCTAssertFalse(locked.isEmpty)
    }

    func testSnippet11() throws {
        let key = try CipherBird.symKeygen()
        var tampered = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
        tampered[tampered.count - 1] ^= 1
        do {
            _ = try CipherBird.xchacha20Decrypt(tampered, key: key)
        } catch let error as CipherBirdError where error.status == .verify {
            print("wrong key, or the message was altered")
        }
    }
}
