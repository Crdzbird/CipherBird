import CipherBirdC
import XCTest

/// Runs every statically linked dependency of the CipherBird XCFramework once,
/// through the C ABI, on whatever slice the test host loads: libsodium,
/// BLAKE3, OpenSSL libcrypto (through MolecularVault's AES-256-GCM-SIV
/// layer), liboqs, blst, secp256k1 and the dr_flac decoder. Used to prove a
/// new slice links and runs, for example a watchOS simulator or watch.
final class EngineSliceTests: XCTestCase {
    override func setUp() {
        super.setUp()
        XCTAssertEqual(cipherbird_init(), CIPHERBIRD_OK)
    }

    func testVersion() {
        XCTAssertFalse(String(cString: cipherbird_version()).isEmpty)
    }

    func testAbiMajorIsFour() {
        XCTAssertEqual(cipherbird_abi_version() >> 16, 4)
        XCTAssertEqual(CIPHERBIRD_VERSION_MAJOR, 4)
    }

    func testBlake3KnownAnswer() throws {
        let digest = try take { cipherbird_blake3(nil, 0, 32, &$0) }
        XCTAssertEqual(hex(digest), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    }

    func testEd25519KnownAnswer() throws {
        let seed = try bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        let (publicKey, secret) = try pair { kp in
            seed.withUnsafeBufferPointer { cipherbird_ed25519_keygen_from_seed($0.baseAddress, $0.count, &kp) }
        }
        XCTAssertEqual(hex(publicKey), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let signature = try call([], secret) { cipherbird_ed25519_sign($0, $1, $2, $3, &$4) }
        XCTAssertEqual(
            hex(signature),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    }

    func testCorruptedEd25519SignatureDoesNotVerify() throws {
        let (publicKey, secret) = try pair { cipherbird_ed25519_keygen(&$0) }
        let message = Array("signed".utf8)
        var signature = try call(message, secret) { cipherbird_ed25519_sign($0, $1, $2, $3, &$4) }
        XCTAssertEqual(verify(message, signature, publicKey) { cipherbird_ed25519_verify($0, $1, $2, $3, $4, $5) }, CIPHERBIRD_OK)
        signature[0] ^= 0x01
        XCTAssertEqual(
            verify(message, signature, publicKey) { cipherbird_ed25519_verify($0, $1, $2, $3, $4, $5) },
            CIPHERBIRD_E_VERIFY)
    }

    func testXChaCha20RoundTrip() throws {
        let key = try random(32)
        let message = Array("watch".utf8)
        let box = try call(message, key) { cipherbird_xchacha20_encrypt($0, $1, $2, $3, nil, 0, &$4) }
        XCTAssertEqual(try call(box, key) { cipherbird_xchacha20_decrypt($0, $1, $2, $3, nil, 0, &$4) }, message)
    }

    func testTamperedXChaCha20CiphertextIsVerifyError() throws {
        let key = try random(32)
        var box = try call(Array("watch".utf8), key) { cipherbird_xchacha20_encrypt($0, $1, $2, $3, nil, 0, &$4) }
        box[box.count - 1] ^= 0x01
        let failure = status { _ = try call(box, key) { cipherbird_xchacha20_decrypt($0, $1, $2, $3, nil, 0, &$4) } }
        XCTAssertEqual(failure, CIPHERBIRD_E_VERIFY)
    }

    func testWrongLengthKeyIsArgumentError() throws {
        let shortKey = [UInt8](repeating: 1, count: 31)
        do {
            _ = try call(Array("x".utf8), shortKey) { cipherbird_xchacha20_encrypt($0, $1, $2, $3, nil, 0, &$4) }
            XCTFail("a 31-byte key was accepted")
        } catch let error as EngineError {
            XCTAssertEqual(error.status, CIPHERBIRD_E_ARGUMENT)
            XCTAssertEqual(error.name, "CIPHERBIRD_E_ARGUMENT")
            XCTAssertFalse(error.message.isEmpty)
        }
    }

    func testMolecularVaultRoundTrip() throws {
        let key = try random(32)
        let message = Array("layered".utf8)
        let envelope = try call(message, key) { cipherbird_molecular_seal_with_key($0, $1, $2, $3, nil, 0, &$4) }
        XCTAssertEqual(try call(envelope, key) { cipherbird_molecular_open_with_key($0, $1, $2, $3, nil, 0, &$4) }, message)
    }

    func testMlKemRoundTrip() throws {
        let (publicKey, secretKey) = try pair { cipherbird_ml_kem_keygen(1, &$0) }
        var encaps = CryptoKemEncapsResult()
        try check(publicKey.withUnsafeBufferPointer {
            cipherbird_ml_kem_encapsulate($0.baseAddress, $0.count, 1, &encaps)
        })
        defer { cipherbird_kem_encaps_free(&encaps) }
        let ciphertext = contents(encaps.ciphertext)
        let shared = contents(encaps.shared_secret)
        XCTAssertEqual(try call(ciphertext, secretKey) { cipherbird_ml_kem_decapsulate($0, $1, $2, $3, 1, &$4) }, shared)
    }

    func testMlDsaSignVerify() throws {
        let (publicKey, secretKey) = try pair { cipherbird_ml_dsa_keygen(1, &$0) }
        let message = Array("ml-dsa".utf8)
        let signature = try call(message, secretKey) { cipherbird_ml_dsa_sign($0, $1, $2, $3, 1, &$4) }
        let valid = verify(message, signature, publicKey) { cipherbird_ml_dsa_verify($0, $1, $2, $3, $4, $5, 1) }
        XCTAssertEqual(valid, CIPHERBIRD_OK)
    }

    func testBlsSignVerify() throws {
        let (publicKey, secretKey) = try pair { cipherbird_bls_keygen(&$0) }
        let message = Array("bls".utf8)
        let signature = try call(message, secretKey) { cipherbird_bls_sign($0, $1, $2, $3, &$4) }
        XCTAssertEqual(verify(message, signature, publicKey) { cipherbird_bls_verify($0, $1, $2, $3, $4, $5) }, CIPHERBIRD_OK)
        let other = Array("not bls".utf8)
        XCTAssertEqual(
            verify(other, signature, publicKey) { cipherbird_bls_verify($0, $1, $2, $3, $4, $5) },
            CIPHERBIRD_E_VERIFY)
    }

    func testFlacSteganographyDecodesTheCarrier() throws {
        let cover = try fixture("carrier", "flac")
        let reference = try Data(contentsOf: fixture("carrier", "pcm"))
        let output = FileManager.default.temporaryDirectory
            .appendingPathComponent("cipherbird-slice-\(UUID().uuidString).flac")
        defer { try? FileManager.default.removeItem(at: output) }
        let payload = Array("hidden on a watch".utf8)
        try check(payload.withUnsafeBufferPointer {
            cipherbird_stego_embed(cover.path, $0.baseAddress, $0.count, output.path)
        })
        XCTAssertEqual(try take { cipherbird_stego_extract(output.path, &$0) }, payload)
        let written = try samples(ofWav: Data(contentsOf: output))
        let expected = samples(ofPcm: reference)
        XCTAssertEqual(written.count, expected.count)
        let drift = zip(written, expected).map { abs(Int($0) - Int($1)) }.reduce(0, +) / max(expected.count, 1)
        XCTAssertLessThan(drift, 64, "the carrier decoded to different audio")
    }

    func testSecp256k1SignVerify() throws {
        let (publicKey, secret) = try pair { cipherbird_secp256k1_keygen(&$0) }
        let digest = [UInt8](repeating: 7, count: 32)
        let recoverable = try call(digest, secret) { d, _, s, sLen, out in cipherbird_secp256k1_sign(d, s, sLen, &out) }
        XCTAssertEqual(recoverable.count, 65)
        let signature = Array(recoverable.prefix(64))
        let valid = digest.withUnsafeBufferPointer { d in
            signature.withUnsafeBufferPointer { s in
                publicKey.withUnsafeBufferPointer {
                    cipherbird_secp256k1_verify(d.baseAddress, s.baseAddress, s.count, $0.baseAddress, $0.count)
                }
            }
        }
        let recovered = try call(digest, recoverable) { d, _, s, _, out in cipherbird_secp256k1_recover(d, s, &out) }
        XCTAssertEqual(recovered, publicKey)
        XCTAssertEqual(valid, CIPHERBIRD_OK)
    }
}
