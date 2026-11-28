import CipherBirdC
import XCTest

/// Runs every statically linked dependency of the CipherBird XCFramework once,
/// through the C ABI, on whatever slice the test host loads: libsodium,
/// BLAKE3, OpenSSL libcrypto (through MolecularVault's AES-256-GCM-SIV
/// layer), liboqs, blst and secp256k1. Used to prove a new slice links and
/// runs, for example a watchOS simulator.
final class EngineSliceTests: XCTestCase {
    override func setUp() {
        super.setUp()
        XCTAssertEqual(cipherbird_init(), 0)
    }

    func testVersion() {
        XCTAssertFalse(String(cString: cipherbird_version()).isEmpty)
    }

    func testBlake3KnownAnswer() throws {
        var result = cipherbird_blake3(nil, 0, 32)
        let digest = try take(&result)
        XCTAssertEqual(hex(digest), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    }

    func testEd25519KnownAnswer() throws {
        let seed = bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        var pair = seed.withUnsafeBufferPointer { cipherbird_ed25519_keygen_from_seed($0.baseAddress, $0.count) }
        defer { cipherbird_keypair_free(&pair) }
        XCTAssertEqual(hex(contents(pair.public_key)), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let secret = contents(pair.secret_key)
        var signed = secret.withUnsafeBufferPointer { cipherbird_ed25519_sign(nil, 0, $0.baseAddress, $0.count) }
        let signature = try take(&signed)
        XCTAssertEqual(
            hex(signature),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    }

    func testXChaCha20RoundTrip() throws {
        let key = try random(32)
        let message = Array("watch".utf8)
        var sealed = call(message, key) { cipherbird_xchacha20_encrypt($0, $1, $2, $3, nil, 0) }
        let box = try take(&sealed)
        var opened = call(box, key) { cipherbird_xchacha20_decrypt($0, $1, $2, $3, nil, 0) }
        XCTAssertEqual(try take(&opened), message)
    }

    func testMolecularVaultRoundTrip() throws {
        let key = try random(32)
        let message = Array("layered".utf8)
        var sealed = call(message, key) { cipherbird_molecular_seal_with_key($0, $1, $2, $3, nil, 0) }
        let envelope = try take(&sealed)
        var opened = call(envelope, key) { cipherbird_molecular_open_with_key($0, $1, $2, $3, nil, 0) }
        XCTAssertEqual(try take(&opened), message)
    }

    func testMlKemRoundTrip() throws {
        var pair = cipherbird_ml_kem_keygen(1)
        defer { cipherbird_keypair_free(&pair) }
        let publicKey = contents(pair.public_key)
        let secretKey = contents(pair.secret_key)
        var error: UnsafeMutablePointer<CChar>?
        var encaps = publicKey.withUnsafeBufferPointer {
            cipherbird_ml_kem_encapsulate($0.baseAddress, $0.count, 1, &error)
        }
        XCTAssertNil(error)
        let ciphertext = contents(encaps.ciphertext)
        let shared = contents(encaps.shared_secret)
        cipherbird_buffer_free(&encaps.ciphertext)
        cipherbird_buffer_free(&encaps.shared_secret)
        var decaps = call(ciphertext, secretKey) { cipherbird_ml_kem_decapsulate($0, $1, $2, $3, 1) }
        XCTAssertEqual(try take(&decaps), shared)
    }

    func testMlDsaSignVerify() throws {
        var pair = cipherbird_ml_dsa_keygen(1)
        defer { cipherbird_keypair_free(&pair) }
        let message = Array("ml-dsa".utf8)
        var signed = call(message, contents(pair.secret_key)) { cipherbird_ml_dsa_sign($0, $1, $2, $3, 1) }
        let signature = try take(&signed)
        let valid = verify(message, signature, contents(pair.public_key)) { cipherbird_ml_dsa_verify($0, $1, $2, $3, $4, $5, 1) }
        XCTAssertEqual(valid, 1)
    }

    func testBlsSignVerify() throws {
        var pair = cipherbird_bls_keygen()
        defer { cipherbird_keypair_free(&pair) }
        let message = Array("bls".utf8)
        var signed = call(message, contents(pair.secret_key)) { cipherbird_bls_sign($0, $1, $2, $3) }
        let signature = try take(&signed)
        XCTAssertEqual(verify(message, signature, contents(pair.public_key)) { cipherbird_bls_verify($0, $1, $2, $3, $4, $5) }, 1)
        let other = Array("not bls".utf8)
        XCTAssertNotEqual(verify(other, signature, contents(pair.public_key)) { cipherbird_bls_verify($0, $1, $2, $3, $4, $5) }, 1)
    }

    func testSecp256k1SignVerify() throws {
        var pair = cipherbird_secp256k1_keygen()
        defer { cipherbird_keypair_free(&pair) }
        let digest = [UInt8](repeating: 7, count: 32)
        let secret = contents(pair.secret_key)
        var signed = digest.withUnsafeBufferPointer { d in
            secret.withUnsafeBufferPointer { cipherbird_secp256k1_sign(d.baseAddress, $0.baseAddress, $0.count) }
        }
        let recoverable = try take(&signed)
        XCTAssertEqual(recoverable.count, 65)
        let signature = Array(recoverable.prefix(64))
        let publicKey = contents(pair.public_key)
        let valid = digest.withUnsafeBufferPointer { d in
            signature.withUnsafeBufferPointer { s in
                publicKey.withUnsafeBufferPointer {
                    cipherbird_secp256k1_verify(d.baseAddress, s.baseAddress, s.count, $0.baseAddress, $0.count)
                }
            }
        }
        var recovered = digest.withUnsafeBufferPointer { d in
            recoverable.withUnsafeBufferPointer { cipherbird_secp256k1_recover(d.baseAddress, $0.baseAddress) }
        }
        XCTAssertEqual(try take(&recovered), publicKey)
        XCTAssertEqual(valid, 1)
    }
}
