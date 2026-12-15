import CipherBirdKit
import XCTest

final class HashingTests: XCTestCase {
    let abc = Data("abc".utf8)

    func testSha2KnownAnswers() throws {
        XCTAssertEqual(try CipherBird.sha256(abc).hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(
            try CipherBird.sha512(abc).hex,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    }

    func testBlake2bKnownAnswer() throws {
        XCTAssertEqual(
            try CipherBird.blake2b(abc).hex,
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
        XCTAssertNotEqual(try CipherBird.blake2b(abc, key: Data(count: 32)), try CipherBird.blake2b(abc))
    }

    func testBlake3KnownAnswerAndLengths() throws {
        XCTAssertEqual(
            try CipherBird.blake3(Data()).hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        )
        XCTAssertEqual(try CipherBird.blake3(abc, length: 64).count, 64)
        XCTAssertEqual(try CipherBird.blake3Keyed(abc, key: Data(count: 32)).count, 32)
        XCTAssertEqual(status { _ = try CipherBird.blake3Keyed(self.abc, key: Data(count: 16)) }, CipherBirdStatus.argument.rawValue)
        let first = try CipherBird.blake3DeriveKey(context: "test 2026 keys", ikm: abc)
        let again = try CipherBird.blake3DeriveKey(context: "test 2026 keys", ikm: abc)
        XCTAssertEqual(first.copyData(), again.copyData())
        XCTAssertEqual(status { _ = try CipherBird.blake3DeriveKey(context: "a\u{0}b", ikm: self.abc) }, CipherBirdStatus.argument.rawValue)
    }

    func testHmacSha256Rfc4231Case6() throws {
        let key = Data(repeating: 0xAA, count: 131)
        let message = Data("Test Using Larger Than Block-Size Key - Hash Key First".utf8)
        let mac = try CipherBird.hmacSha256(message, key: key)
        XCTAssertEqual(mac.hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        XCTAssertTrue(try CipherBird.hmacSha256Verify(message, mac: mac, key: key))
        XCTAssertFalse(try CipherBird.hmacSha256Verify(abc, mac: mac, key: key))
    }

    func testHmacSha512RoundTrip() throws {
        let key = try CipherBird.randomBytes(64)
        let mac = try CipherBird.hmacSha512(abc, key: key)
        XCTAssertEqual(mac.count, 64)
        XCTAssertTrue(try CipherBird.hmacSha512Verify(abc, mac: mac, key: key))
        var bad = mac
        bad[0] ^= 1
        XCTAssertFalse(try CipherBird.hmacSha512Verify(abc, mac: bad, key: key))
    }

    func testHkdfRfc5869Case1() throws {
        let ikm = Data(repeating: 0x0B, count: 22)
        let salt = Data(hex: "000102030405060708090a0b0c")
        let info = Data(hex: "f0f1f2f3f4f5f6f7f8f9")
        let okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        XCTAssertEqual(try CipherBird.hkdfDerive(ikm, salt: salt, info: info, length: 42).copyData().hex, okm)
        let prk = try CipherBird.hkdfExtract(ikm, salt: salt)
        XCTAssertEqual(prk.copyData().hex, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        XCTAssertEqual(try CipherBird.hkdfExpand(prk, info: info, length: 42).copyData().hex, okm)
    }

    func testArgon2idHashVerifyAndDerive() throws {
        let phc = try CipherBird.argon2idHashStr("correct horse", ops: 1, mem: 8 * 1024 * 1024)
        XCTAssertTrue(phc.hasPrefix("$argon2id$"))
        XCTAssertTrue(try CipherBird.argon2idVerifyStr("correct horse", phc: phc))
        XCTAssertFalse(try CipherBird.argon2idVerifyStr("wrong horse", phc: phc))
        XCTAssertTrue(try CipherBird.argon2idVerifyStr(Data("correct horse".utf8), phc: phc))
        XCTAssertEqual(status { _ = try CipherBird.argon2idHashStr("a\u{0}b", ops: 1, mem: 8192) }, CipherBirdStatus.argument.rawValue)

        let salt = Data(repeating: 7, count: 16)
        let key = try CipherBird.argon2idDerive("pass", salt: salt, ops: 1, mem: 8 * 1024 * 1024)
        let again = try CipherBird.argon2idDerive(Data("pass".utf8), salt: salt, ops: 1, mem: 8 * 1024 * 1024)
        XCTAssertEqual(key.count, 32)
        XCTAssertEqual(key.copyData(), again.copyData())
        XCTAssertEqual(
            status { _ = try CipherBird.argon2idDerive("pass", salt: Data(count: 3), ops: 1, mem: 8 * 1024 * 1024) },
            CipherBirdStatus.argument.rawValue
        )
    }
}
