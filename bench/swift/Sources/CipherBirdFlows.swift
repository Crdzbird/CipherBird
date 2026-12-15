import Foundation

/// CipherBird through its C ABI, for the flow-* workflows.
struct CipherBirdFlows: FlowStack {
    typealias Pair = (pub: [UInt8], sec: [UInt8])
    static let lib = CipherBirdSymmetric.lib
    let version: String
    let notes = "C ABI; results copied into Swift arrays"
    private let ed: Pair = CipherBirdC.keyPair { cipherbird_ed25519_keygen(&$0) }
    private let kem: Pair = CipherBirdC.keyPair { cipherbird_hybrid_kem_keygen(&$0) }
    private let p256: Pair = CipherBirdC.keyPair { cipherbird_p256_keygen(&$0) }

    init(version: String) { self.version = version }

    func derive(_ password: String, _ salt: [UInt8]) -> [UInt8]? { CipherBirdSymmetric.argon2id(password, salt) }
    func seal(_ key: [UInt8], _ message: [UInt8]) -> [UInt8] { CipherBirdSymmetric.gcm(message, key) }
    func open(_ key: [UInt8], _ sealed: [UInt8]) -> [UInt8] { CipherBirdSymmetric.gcmOpen(sealed, key) }
    func sha256(_ message: [UInt8]) -> [UInt8] { CipherBirdSymmetric.sha256(message) }
    func sign(_ m: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_ed25519_sign(m, m.count, ed.sec, ed.sec.count, &$0) }
    }
    func verify(_ m: [UInt8], _ s: [UInt8]) -> Bool {
        CipherBirdC.verified(cipherbird_ed25519_verify(m, m.count, s, s.count, ed.pub, ed.pub.count))
    }
    func encaps() -> (ct: [UInt8], key: [UInt8]) {
        let e = CipherBirdC.encaps { cipherbird_hybrid_kem_encapsulate(kem.pub, kem.pub.count, &$0) }
        return (e.ct, e.ss)
    }
    func decaps(_ ct: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_hybrid_kem_decapsulate(ct, ct.count, kem.sec, kem.sec.count, &$0) }
    }
    func signP256(_ m: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_p256_sign(p256.sec, p256.sec.count, m, m.count, &$0) }
    }
    func verifyP256(_ m: [UInt8], _ s: [UInt8]) -> Bool {
        CipherBirdC.verified(cipherbird_p256_verify(p256.pub, p256.pub.count, m, m.count, s, s.count))
    }
}
