import CipherBirdKit
import XCTest

final class SymmetricTests: XCTestCase {
    let message = Data("attack at dawn".utf8)
    let aad = Data("record 7".utf8)

    typealias Seal = (Data, SecretBytes, Data) throws -> Data

    func roundTrip(_ name: String, overhead: Int, seal: Seal, open: Seal) throws {
        let key = try CipherBird.symKeygen()
        XCTAssertEqual(key.count, 32)
        let sealed = try seal(message, key, aad)
        XCTAssertEqual(sealed.count, message.count + overhead, name)
        XCTAssertEqual(try open(sealed, key, aad), message, name)

        var tampered = sealed
        tampered[tampered.count - 1] ^= 1
        XCTAssertEqual(status { _ = try open(tampered, key, self.aad) }, CipherBirdStatus.verify.rawValue, name)
        XCTAssertEqual(status { _ = try open(sealed, key, Data("record 8".utf8)) }, CipherBirdStatus.verify.rawValue, name)
        let other = try CipherBird.symKeygen()
        XCTAssertEqual(status { _ = try open(sealed, other, self.aad) }, CipherBirdStatus.verify.rawValue, name)
        XCTAssertEqual(status { _ = try seal(self.message, SecretBytes(Data(count: 31)), self.aad) }, CipherBirdStatus.argument.rawValue, name)
    }

    func testXChaCha20Poly1305() throws {
        try roundTrip(
            "xchacha20",
            overhead: 40,
            seal: { try CipherBird.xchacha20Encrypt($0, key: $1, aad: $2) },
            open: { try CipherBird.xchacha20Decrypt($0, key: $1, aad: $2) }
        )
    }

    func testAes256Gcm() throws {
        XCTAssertTrue(CipherBird.aes256gcmAvailable)
        try roundTrip(
            "aes256gcm",
            overhead: 28,
            seal: { try CipherBird.aes256gcmEncrypt($0, key: $1, aad: $2) },
            open: { try CipherBird.aes256gcmDecrypt($0, key: $1, aad: $2) }
        )
    }

    func testCommittingAead() throws {
        let key = try CipherBird.symKeygen()
        let sealed = try CipherBird.committingEncrypt(message, key: key, aad: aad)
        XCTAssertEqual(try CipherBird.committingDecrypt(sealed, key: key, aad: aad), message)
        let other = try CipherBird.symKeygen()
        XCTAssertEqual(status { _ = try CipherBird.committingDecrypt(sealed, key: other, aad: self.aad) }, CipherBirdStatus.verify.rawValue)
    }

    func testAadDefaultsToEmpty() throws {
        let key = try CipherBird.symKeygen()
        let sealed = try CipherBird.xchacha20Encrypt(message, key: key)
        XCTAssertEqual(try CipherBird.xchacha20Decrypt(sealed, key: key, aad: Data()), message)
    }

    func testSecretStreamRoundTrip() throws {
        let key = try CipherBird.symKeygen()
        let writer = try SecretStreamEncryptor(key: key)
        XCTAssertEqual(writer.header.count, 24)
        let first = try writer.push(Data("part one ".utf8))
        let last = try writer.finish(Data("part two".utf8))
        XCTAssertTrue(writer.isFinished)
        XCTAssertEqual(first.count, 9 + 17)
        XCTAssertEqual(status { _ = try writer.push(Data()) }, CipherBirdStatus.state.rawValue)

        let reader = try SecretStreamDecryptor(key: key, header: writer.header)
        let one = try reader.pull(first)
        XCTAssertEqual(one.tag, .message)
        XCTAssertFalse(one.isFinal)
        let two = try reader.pull(last)
        XCTAssertTrue(two.isFinal)
        XCTAssertEqual(one.plaintext + two.plaintext, Data("part one part two".utf8))
        XCTAssertEqual(status { _ = try reader.pull(last) }, CipherBirdStatus.state.rawValue)
    }

    func testSecretStreamRejectsReorderAndBadSizes() throws {
        let key = try CipherBird.symKeygen()
        let writer = try SecretStreamEncryptor(key: key)
        _ = try writer.push(Data("a".utf8))
        let second = try writer.push(Data("b".utf8))
        let reader = try SecretStreamDecryptor(key: key, header: writer.header)
        XCTAssertEqual(status { _ = try reader.pull(second) }, CipherBirdStatus.verify.rawValue)
        XCTAssertEqual(status { _ = try SecretStreamEncryptor(key: Data(count: 16)) }, CipherBirdStatus.argument.rawValue)
        XCTAssertEqual(status { _ = try SecretStreamDecryptor(key: key, header: Data(count: 8)) }, CipherBirdStatus.argument.rawValue)
    }
}
