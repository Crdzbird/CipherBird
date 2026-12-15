import Foundation

/// CipherBird's signatures, key agreement and post-quantum KEM and signatures through the C ABI.
struct CipherBirdAsymmetric {
    private static let lib = CipherBirdSymmetric.lib
    let version: String

    private static func edSign(_ m: [UInt8], _ sk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_ed25519_sign(m, m.count, sk, sk.count, &$0) }
    }
    private static func p256Sign(_ m: [UInt8], _ sk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_p256_sign(sk, sk.count, m, m.count, &$0) }
    }
    private static func blsSign(_ m: [UInt8], _ sk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_bls_sign(m, m.count, sk, sk.count, &$0) }
    }
    private static func dsaSign(_ m: [UInt8], _ sk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_ml_dsa_sign(m, m.count, sk, sk.count, CIPHERBIRD_ML_DSA_65, &$0) }
    }
    private static func x25519(_ sk: [UInt8], _ pk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_x25519_shared_secret(sk, sk.count, pk, pk.count, &$0) }
    }
    private static func kemEncaps(_ pk: [UInt8]) -> (ct: [UInt8], ss: [UInt8]) {
        CipherBirdC.encaps { cipherbird_ml_kem_encapsulate(pk, pk.count, CIPHERBIRD_ML_KEM_768, &$0) }
    }
    private static func kemDecaps(_ ct: [UInt8], _ sk: [UInt8]) -> [UInt8] {
        CipherBirdC.buffer { cipherbird_ml_kem_decapsulate(ct, ct.count, sk, sk.count, CIPHERBIRD_ML_KEM_768, &$0) }
    }
    private static func hybridRoundTrip(_ kp: (pub: [UInt8], sec: [UInt8])) -> (ss: [UInt8], back: [UInt8]) {
        let enc = CipherBirdC.encaps { cipherbird_hybrid_kem_encapsulate(kp.pub, kp.pub.count, &$0) }
        let back = CipherBirdC.buffer { cipherbird_hybrid_kem_decapsulate(enc.ct, enc.ct.count, kp.sec, kp.sec.count, &$0) }
        return (enc.ss, back)
    }

    private static let ed = CipherBirdC.keyPair { cipherbird_ed25519_keygen(&$0) }
    private static let p256 = CipherBirdC.keyPair { cipherbird_p256_keygen(&$0) }
    private static let bls = CipherBirdC.keyPair { cipherbird_bls_keygen(&$0) }
    private static let dsa = CipherBirdC.keyPair { cipherbird_ml_dsa_keygen(CIPHERBIRD_ML_DSA_65, &$0) }
    private static let kem = CipherBirdC.keyPair { cipherbird_ml_kem_keygen(CIPHERBIRD_ML_KEM_768, &$0) }
    private static let hybrid = CipherBirdC.keyPair { cipherbird_hybrid_kem_keygen(&$0) }
    private static let xa = CipherBirdC.keyPair { cipherbird_x25519_keygen(&$0) }
    private static let xb = CipherBirdC.keyPair { cipherbird_x25519_keygen(&$0) }

    /// Aborts unless every operation timed below gives a correct answer.
    func check() {
        let m = Bench.random(Sizes.signed)
        let e = Self.ed, p = Self.p256, l = Self.bls, d = Self.dsa
        Checks.require(CipherBirdC.verified(cipherbird_ed25519_verify(m, m.count, Self.edSign(m, e.sec), 64,
                                                                     e.pub, e.pub.count)), "cipherbird Ed25519")
        let ps = Self.p256Sign(m, p.sec)
        Checks.require(CipherBirdC.verified(cipherbird_p256_verify(p.pub, p.pub.count, m, m.count, ps, ps.count)),
                       "cipherbird P-256")
        let ls = Self.blsSign(m, l.sec)
        Checks.require(CipherBirdC.verified(cipherbird_bls_verify(m, m.count, ls, ls.count, l.pub, l.pub.count)),
                       "cipherbird BLS12-381")
        let ds = Self.dsaSign(m, d.sec)
        Checks.require(CipherBirdC.verified(cipherbird_ml_dsa_verify(m, m.count, ds, ds.count, d.pub, d.pub.count,
                                                                    CIPHERBIRD_ML_DSA_65)), "cipherbird ML-DSA-65")
        let k1 = CipherBirdC.keyPair { cipherbird_secp256k1_keygen(&$0) }
        let digest = Bench.random(32)
        let ks = CipherBirdC.buffer { cipherbird_secp256k1_sign(digest, k1.sec, k1.sec.count, &$0) }
        Checks.require(CipherBirdC.verified(cipherbird_secp256k1_verify(digest, ks, 64, k1.pub, k1.pub.count)),
                       "cipherbird secp256k1")
        Checks.require(Self.x25519(Self.xa.sec, Self.xb.pub) == Self.x25519(Self.xb.sec, Self.xa.pub),
                       "cipherbird X25519 agreement")
        let enc = Self.kemEncaps(Self.kem.pub)
        Checks.require(Self.kemDecaps(enc.ct, Self.kem.sec) == enc.ss, "cipherbird ML-KEM-768 agreement")
        let h = Self.hybridRoundTrip(Self.hybrid)
        Checks.require(h.ss == h.back, "cipherbird hybrid KEM agreement")
    }

    /// Times every asymmetric operation of the list.
    func run(_ b: Bench) {
        let lib = Self.lib, n = Sizes.signed, m = Bench.random(n)
        let e = Self.ed, p = Self.p256, l = Self.bls, d = Self.dsa
        let es = Self.edSign(m, e.sec), ps = Self.p256Sign(m, p.sec), ls = Self.blsSign(m, l.sec), ds = Self.dsaSign(m, d.sec)
        b.measure(lib, version, "ed25519-keygen", 0, "") { CipherBirdC.keyPair { cipherbird_ed25519_keygen(&$0) }.pub.count }
        b.measure(lib, version, "ed25519-sign", n, "") { Int(Self.edSign(m, e.sec)[0]) }
        b.measure(lib, version, "ed25519-verify", n, "") {
            CipherBirdC.verified(cipherbird_ed25519_verify(m, n, es, es.count, e.pub, e.pub.count)) ? 1 : 0
        }
        b.measure(lib, version, "x25519", 0, "") { Int(Self.x25519(Self.xa.sec, Self.xb.pub)[0]) }
        b.measure(lib, version, "p256-sign", n, "raw r||s, RFC 6979; OpenSSL") { Int(Self.p256Sign(m, p.sec)[0]) }
        b.measure(lib, version, "p256-verify", n, "raw r||s; OpenSSL") {
            CipherBirdC.verified(cipherbird_p256_verify(p.pub, p.pub.count, m, n, ps, ps.count)) ? 1 : 0
        }
        let k1 = CipherBirdC.keyPair { cipherbird_secp256k1_keygen(&$0) }, digest = Bench.random(32)
        b.measure(lib, version, "secp256k1-sign", Sizes.key, "65-byte signature with recovery id") {
            Int(CipherBirdC.buffer { cipherbird_secp256k1_sign(digest, k1.sec, k1.sec.count, &$0) }[0])
        }
        let ct = Self.kemEncaps(Self.kem.pub).ct
        b.measure(lib, version, "mlkem768-keygen", 0, "liboqs") {
            CipherBirdC.keyPair { cipherbird_ml_kem_keygen(CIPHERBIRD_ML_KEM_768, &$0) }.pub.count
        }
        b.measure(lib, version, "mlkem768-encaps", 0, "liboqs") { Int(Self.kemEncaps(Self.kem.pub).ss[0]) }
        b.measure(lib, version, "mlkem768-decaps", 0, "liboqs") { Int(Self.kemDecaps(ct, Self.kem.sec)[0]) }
        b.measure(lib, version, "mldsa65-keygen", 0, "liboqs") {
            CipherBirdC.keyPair { cipherbird_ml_dsa_keygen(CIPHERBIRD_ML_DSA_65, &$0) }.pub.count
        }
        b.measure(lib, version, "mldsa65-sign", n, "liboqs") { Int(Self.dsaSign(m, d.sec)[0]) }
        b.measure(lib, version, "mldsa65-verify", n, "liboqs") {
            CipherBirdC.verified(cipherbird_ml_dsa_verify(m, n, ds, ds.count, d.pub, d.pub.count, CIPHERBIRD_ML_DSA_65)) ? 1 : 0
        }
        b.measure(lib, version, "hybrid-kem-x25519-mlkem768", 0, "CipherBird combiner, not X-Wing") {
            Int(Self.hybridRoundTrip(Self.hybrid).back[0])
        }
        b.measure(lib, version, "bls12381-sign", n, "basic scheme, 96-byte signature; blst") { Int(Self.blsSign(m, l.sec)[0]) }
        b.measure(lib, version, "bls12381-verify", n, "basic scheme; blst") {
            CipherBirdC.verified(cipherbird_bls_verify(m, n, ls, ls.count, l.pub, l.pub.count)) ? 1 : 0
        }
    }
}
