import CipherBirdKit
import XCTest

final class PostQuantumTests: XCTestCase {
    let message = Data("post-quantum".utf8)

    func testMlKemAtEveryLevel() throws {
        for level in MlKemLevel.allCases {
            let pair = try CipherBird.mlKemKeygen(level)
            let sent = try CipherBird.mlKemEncapsulate(publicKey: pair.publicKey, level: level)
            let received = try CipherBird.mlKemDecapsulate(ciphertext: sent.ciphertext, secretKey: pair.secretKey, level: level)
            XCTAssertEqual(sent.sharedSecret.count, 32)
            XCTAssertEqual(received.copyData(), sent.sharedSecret.copyData(), "\(level)")
        }
        let pair768 = try CipherBird.mlKemKeygen()
        XCTAssertEqual(pair768.publicKey.count, 1184)
        XCTAssertEqual(
            status { _ = try CipherBird.mlKemEncapsulate(publicKey: pair768.publicKey, level: .level1024) },
            CipherBirdStatus.argument.rawValue
        )
    }

    func testMlDsaAtEveryLevel() throws {
        for level in MlDsaLevel.allCases {
            let pair = try CipherBird.mlDsaKeygen(level)
            let signature = try CipherBird.mlDsaSign(message, secretKey: pair.secretKey, level: level)
            XCTAssertTrue(try CipherBird.mlDsaVerify(message, signature: signature, publicKey: pair.publicKey, level: level))
            XCTAssertFalse(try CipherBird.mlDsaVerify(Data("other".utf8), signature: signature, publicKey: pair.publicKey, level: level))
        }
    }

    func testSlhDsaFast128() throws {
        for hash in SlhDsaHash.allCases {
            let pair = try CipherBird.slhDsaKeygen(.fast128, hash: hash)
            let signature = try CipherBird.slhDsaSign(message, secretKey: pair.secretKey, hash: hash)
            XCTAssertTrue(try CipherBird.slhDsaVerify(message, signature: signature, publicKey: pair.publicKey, hash: hash))
            XCTAssertFalse(try CipherBird.slhDsaVerify(Data(), signature: signature, publicKey: pair.publicKey, hash: hash))
        }
    }

    func testHybridKems() throws {
        let hybrid = try CipherBird.hybridKemKeygen()
        let sent = try CipherBird.hybridKemEncapsulate(publicKey: hybrid.publicKey)
        let got = try CipherBird.hybridKemDecapsulate(ciphertext: sent.ciphertext, secretKey: hybrid.secretKey)
        XCTAssertEqual(got.copyData(), sent.sharedSecret.copyData())

        let sntrup = try CipherBird.sntrupX25519Keygen()
        let sentS = try CipherBird.sntrupX25519Encapsulate(publicKey: sntrup.publicKey)
        let gotS = try CipherBird.sntrupX25519Decapsulate(ciphertext: sentS.ciphertext, secretKey: sntrup.secretKey)
        XCTAssertEqual(gotS.copyData(), sentS.sharedSecret.copyData())

        let xwing = try CipherBird.xwingKeygen()
        XCTAssertEqual(xwing.publicKey.count, 1216)
        let sentX = try CipherBird.xwingEncapsulate(publicKey: xwing.publicKey)
        XCTAssertEqual(sentX.ciphertext.count, 1120)
        let gotX = try CipherBird.xwingDecapsulate(ciphertext: sentX.ciphertext, secretKey: xwing.secretKey)
        XCTAssertEqual(gotX.copyData(), sentX.sharedSecret.copyData())
        let seed = Data(repeating: 9, count: 32)
        XCTAssertEqual(try CipherBird.xwingKeypairFromSeed(seed).publicKey, try CipherBird.xwingKeypairFromSeed(seed).publicKey)
    }

    func testHybridSignature() throws {
        let pair = try CipherBird.hybridSigKeygen()
        let signature = try CipherBird.hybridSigSign(message, secretKey: pair.secretKey)
        XCTAssertTrue(try CipherBird.hybridSigVerify(message, signature: signature, publicKey: pair.publicKey))
        var forged = signature
        forged[0] ^= 1
        XCTAssertFalse(try CipherBird.hybridSigVerify(message, signature: forged, publicKey: pair.publicKey))
    }
}
