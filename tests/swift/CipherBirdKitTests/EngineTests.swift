import CipherBirdKit
import XCTest

final class EngineTests: XCTestCase {
    func testEngineSpeaksAbiV4() throws {
        try CipherBird.initialize()
        XCTAssertEqual(CipherBird.abiVersion >> 16, 4)
        XCTAssertTrue(CipherBird.version.hasPrefix("4."))
    }

    func testFeaturesOfTheShippedEngine() {
        let features = CipherBird.features
        for feature in [EngineFeature.classic, .blake3, .postQuantum, .openssl, .hybrid, .bls] {
            XCTAssertTrue(features.contains(feature), "missing \(feature)")
        }
        XCTAssertFalse(features.contains(.testHooks))
    }

    func testStatusNamesMatchTheEngine() {
        XCTAssertEqual(CipherBirdStatus.ok.name, "CIPHERBIRD_OK")
        XCTAssertEqual(CipherBirdStatus.verify.name, "CIPHERBIRD_E_VERIFY")
        XCTAssertEqual(CipherBirdStatus.internal.name, "CIPHERBIRD_E_INTERNAL")
        XCTAssertEqual(CipherBirdStatus(rawValue: 99).name, "CIPHERBIRD_E_UNKNOWN")
    }

    func testRandomBytesAndSecureEqual() throws {
        let a = try CipherBird.randomBytes(32)
        XCTAssertEqual(a.count, 32)
        XCTAssertNotEqual(a, try CipherBird.randomBytes(32))
        XCTAssertTrue(try CipherBird.secureEqual(a, Array(a)))
        XCTAssertFalse(try CipherBird.secureEqual(a, a.prefix(31)))
    }

    func testTrueRandomBytesComeFromMeasuredNoise() throws {
        XCTAssertThrowsError(try CipherBird.trueRandomBytes(0))
        guard CipherBird.trueRandomAvailable else {
            XCTAssertThrowsError(try CipherBird.trueRandomBytes(32))
            return
        }
        guard let a = try? CipherBird.trueRandomBytes(32),
              let b = try? CipherBird.trueRandomBytes(32) else {
            throw XCTSkip("this machine has too little timing noise")
        }
        XCTAssertEqual(a.count, 32)
        XCTAssertNotEqual(a, b)
    }

    func testEngineErrorCarriesStatusAndMessage() {
        do {
            _ = try CipherBird.xchacha20Encrypt(Data("abc".utf8), key: Data(count: 5))
            XCTFail("a 5-byte key was accepted")
        } catch let error as CipherBirdError {
            XCTAssertEqual(error.status, .argument)
            XCTAssertEqual(error.statusName, "CIPHERBIRD_E_ARGUMENT")
            XCTAssertFalse(error.message.isEmpty)
            XCTAssertTrue(error.description.hasPrefix("CIPHERBIRD_E_ARGUMENT: "))
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testSecretBytesHidesItsBytes() throws {
        let secret = SecretBytes(Data([1, 2, 3]))
        XCTAssertEqual(secret.count, 3)
        XCTAssertEqual(secret.copyData(), Data([1, 2, 3]))
        XCTAssertEqual("\(secret)", "SecretBytes(3 bytes)")
        XCTAssertEqual(SecretBytes(Data()).count, 0)
    }

    func testCallsFromManyThreads() throws {
        let expected = try CipherBird.sha256(Data("abc".utf8))
        let results = UnsafeMutableBufferPointer<Bool>.allocate(capacity: 64)
        defer { results.deallocate() }
        DispatchQueue.concurrentPerform(iterations: 64) { index in
            let key = try? CipherBird.symKeygen()
            let sealed = key.flatMap { try? CipherBird.xchacha20Encrypt(Data("abc".utf8), key: $0) }
            let opened = sealed.flatMap { sealed in key.flatMap { try? CipherBird.xchacha20Decrypt(sealed, key: $0) } }
            results[index] = (try? CipherBird.sha256(opened ?? Data())) == expected
        }
        XCTAssertTrue(results.allSatisfy { $0 })
    }
}
