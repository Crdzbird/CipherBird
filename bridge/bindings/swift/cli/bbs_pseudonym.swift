/// CipherBird Swift: BBS per-verifier pseudonyms + blind issuance
/// (draft-irtf-cfrg-bbs-per-verifier-linkability-02 / -blind-signatures-02).
/// The pseudonym ciphersuite is applied internally by the C ABI. Scalar inputs
/// (proverNyms, nymSecrets, secretProverBlind, signerNymEntropy) are 32-byte
/// big-endian. Build/run the smoke with the Makefile target
/// `swift-bbs-pseudonym`.
import Foundation

/// A failed engine call: the CryptoStatus the C ABI returned (one of the
/// CIPHERBIRD_* constants), its constant name, and the message
/// cipherbird_last_error() gave right after the call on the same thread.
struct CipherBirdError: Error, CustomStringConvertible {
    let status: CryptoStatus
    let name: String
    let message: String

    init(_ status: CryptoStatus) {
        message = String(cString: cipherbird_last_error())
        name = String(cString: cipherbird_status_name(status))
        self.status = status
    }

    var description: String { "\(name): \(message)" }
}

/// Throws a CipherBirdError unless the status is CIPHERBIRD_OK.
func checked(_ status: CryptoStatus) throws {
    if status != CIPHERBIRD_OK { throw CipherBirdError(status) }
}

/// The result of a check function: true for CIPHERBIRD_OK, false for
/// CIPHERBIRD_E_VERIFY, and a thrown CipherBirdError for any other status.
func verified(_ status: CryptoStatus) throws -> Bool {
    if status == CIPHERBIRD_OK { return true }
    if status == CIPHERBIRD_E_VERIFY { return false }
    throw CipherBirdError(status)
}

/// Runs a call that writes a CryptoBuffer and returns its bytes, freeing the buffer.
func buffer(_ call: (inout CryptoBuffer) -> CryptoStatus) throws -> [UInt8] {
    var out = CryptoBuffer()
    try checked(call(&out))
    defer { cipherbird_buffer_free(&out) }
    return Array(UnsafeBufferPointer(start: out.data, count: out.len))
}

/// Runs a call that writes a CryptoKeyPair and returns (public, secret), freeing the pair.
func keyPair(_ call: (inout CryptoKeyPair) -> CryptoStatus) throws -> ([UInt8], [UInt8]) {
    var kp = CryptoKeyPair()
    try checked(call(&kp))
    defer { cipherbird_keypair_free(&kp) }
    return (Array(UnsafeBufferPointer(start: kp.public_key.data, count: kp.public_key.len)),
            Array(UnsafeBufferPointer(start: kp.secret_key.data, count: kp.secret_key.len)))
}

/// Runs a call that writes an opaque handle and returns it.
func handle(_ call: (inout OpaquePointer?) -> CryptoStatus) throws -> OpaquePointer {
    var out: OpaquePointer? = nil
    try checked(call(&out))
    return out!
}

/// Runs a call with two CryptoBuffer outputs (a side output, then the main
/// one) and returns (main, side), freeing both.
private func twoBuffers(_ call: (inout CryptoBuffer, inout CryptoBuffer) -> CryptoStatus) throws -> ([UInt8], [UInt8]) {
    var side = CryptoBuffer(), main = CryptoBuffer()
    defer { cipherbird_buffer_free(&side); cipherbird_buffer_free(&main) }
    try checked(call(&side, &main))
    return (Array(UnsafeBufferPointer(start: main.data, count: main.len)),
            Array(UnsafeBufferPointer(start: side.data, count: side.len)))
}

private func withPtrs<R>(_ datas: [[UInt8]?], _ body: ([(UnsafePointer<UInt8>?, Int)]) throws -> R) rethrows -> R {
    func rec(_ i: Int, _ acc: [(UnsafePointer<UInt8>?, Int)]) throws -> R {
        if i == datas.count { return try body(acc) }
        guard let d = datas[i] else { return try rec(i + 1, acc + [(nil, 0)]) }
        return try d.withUnsafeBufferPointer { try rec(i + 1, acc + [($0.baseAddress, d.count)]) }
    }
    return try rec(0, [])
}

private func withMsgArrays<R>(_ msgs: [[UInt8]],
    _ body: (UnsafePointer<UnsafePointer<UInt8>?>?, UnsafePointer<Int>?, Int) throws -> R) rethrows -> R {
    func rec(_ i: Int, _ ptrs: [UnsafePointer<UInt8>?], _ lens: [Int]) throws -> R {
        if i == msgs.count {
            return try ptrs.withUnsafeBufferPointer { pp in
                try lens.withUnsafeBufferPointer { lp in try body(pp.baseAddress, lp.baseAddress, msgs.count) }
            }
        }
        return try msgs[i].withUnsafeBufferPointer { bp in
            try rec(i + 1, ptrs + [bp.baseAddress], lens + [msgs[i].count])
        }
    }
    return try rec(0, [], [])
}

/// BBS per-verifier pseudonyms + blind issuance. Stateless.
enum BbsNym {
    /// Commit committedMessages + proverNyms to (commitmentWithProof, secretProverBlind).
    static func commitWithNym(committed: [[UInt8]], proverNyms: [[UInt8]]) throws -> (commitmentWithProof: [UInt8], secretProverBlind: [UInt8]) {
        try withMsgArrays(committed) { cm, cl, cn in
            try withMsgArrays(proverNyms) { pm, pl, pn in
                try twoBuffers { cipherbird_bbs_commit_with_nym(cm, cl, cn, pm, pl, pn, &$0, &$1) }
            }
        }
    }

    /// Blind-sign over the commitment + signer messages to 80-byte signature.
    static func blindSignWithNym(sk: [UInt8], pk: [UInt8], commitmentWithProof: [UInt8], header: [UInt8],
                                 messages: [[UInt8]], signerNymEntropy: [UInt8], lengthNymVector: UInt64) throws -> [UInt8] {
        try withMsgArrays(messages) { mp, ml, n in
            try withPtrs([sk, pk, commitmentWithProof, header, signerNymEntropy]) { p in
                try buffer { cipherbird_bbs_blind_sign_with_nym(p[0].0, p[0].1, p[1].0, p[1].1,
                    p[2].0, p[2].1, p[3].0, p[3].1, mp, ml, n, p[4].0, p[4].1, lengthNymVector, &$0) }
            }
        }
    }

    /// nym_secrets = proverNyms with the last element += signerNymEntropy.
    static func finalizeNymSecrets(proverNyms: [[UInt8]], signerNymEntropy: [UInt8]) throws -> [UInt8] {
        try withMsgArrays(proverNyms) { pm, pl, pn in
            try withPtrs([signerNymEntropy]) { p in
                try buffer { cipherbird_bbs_finalize_nym_secrets(pm, pl, pn, p[0].0, p[0].1, &$0) }
            }
        }
    }

    /// Deterministic pseudonym (48-byte compressed G1 point) for a context.
    static func calculatePseudonym(contextId: [UInt8], nymSecrets: [[UInt8]]) throws -> [UInt8] {
        try withMsgArrays(nymSecrets) { nm, nl, nn in
            try withPtrs([contextId]) { p in
                try buffer { cipherbird_bbs_calculate_pseudonym(p[0].0, p[0].1, nm, nl, nn, &$0) }
            }
        }
    }

    /// Pseudonym-bound selective-disclosure proof to (proof, pseudonym).
    static func proofGenWithPseudonym(pk: [UInt8], signature: [UInt8], header: [UInt8], ph: [UInt8], contextId: [UInt8],
                                      signerMessages: [[UInt8]], committedMessages: [[UInt8]], secretProverBlind: [UInt8],
                                      nymSecrets: [[UInt8]], disclosedSignerIndexes: [UInt64],
                                      disclosedCommittedIndexes: [UInt64]) throws -> (proof: [UInt8], pseudonym: [UInt8]) {
        try withMsgArrays(signerMessages) { sm, sl, sn in
            try withMsgArrays(committedMessages) { cm, cl, cn in
                try withMsgArrays(nymSecrets) { nm, nl, nn in
                    try disclosedSignerIndexes.withUnsafeBufferPointer { si in
                        try disclosedCommittedIndexes.withUnsafeBufferPointer { ci in
                            try withPtrs([pk, signature, header, ph, contextId, secretProverBlind]) { p in
                                try twoBuffers { cipherbird_bbs_proof_gen_with_pseudonym(
                                    p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1, p[4].0, p[4].1,
                                    sm, sl, sn, cm, cl, cn, p[5].0, p[5].1, nm, nl, nn,
                                    si.baseAddress, disclosedSignerIndexes.count,
                                    ci.baseAddress, disclosedCommittedIndexes.count, &$0, &$1) }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Verify a pseudonym-bound proof. disclosedMessages/disclosedIndexes are the
    /// COMBINED signer+committed disclosures (committed index j passed as j+L+1).
    static func proofVerifyWithPseudonym(pk: [UInt8], proof: [UInt8], header: [UInt8], ph: [UInt8], contextId: [UInt8],
                                         pseudonym: [UInt8], L: UInt64, lengthNymVector: UInt64,
                                         disclosedMessages: [[UInt8]], disclosedIndexes: [UInt64]) throws -> Bool {
        try withMsgArrays(disclosedMessages) { mp, ml, n in
            try disclosedIndexes.withUnsafeBufferPointer { ip in
                try withPtrs([pk, proof, header, ph, contextId, pseudonym]) { p in
                    try verified(cipherbird_bbs_proof_verify_with_pseudonym(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1,
                        p[3].0, p[3].1, p[4].0, p[4].1, p[5].0, p[5].1, L, lengthNymVector,
                        mp, ml, n, ip.baseAddress, disclosedIndexes.count))
                }
            }
        }
    }


    /// Commit to committedMessages (the signer never learns them) to
    /// (commitmentWithProof, secretProverBlind).
    static func blindCommit(committed: [[UInt8]]) throws -> (commitmentWithProof: [UInt8], secretProverBlind: [UInt8]) {
        try withMsgArrays(committed) { cm, cl, cn in
            try twoBuffers { cipherbird_bbs_blind_commit(cm, cl, cn, &$0, &$1) }
        }
    }

    /// Blind-sign over the commitment + signer messages to 80-byte signature.
    static func blindSign(sk: [UInt8], pk: [UInt8], commitmentWithProof: [UInt8], header: [UInt8],
                          messages: [[UInt8]]) throws -> [UInt8] {
        try withMsgArrays(messages) { mp, ml, n in
            try withPtrs([sk, pk, commitmentWithProof, header]) { p in
                try buffer { cipherbird_bbs_blind_sign(p[0].0, p[0].1, p[1].0, p[1].1,
                    p[2].0, p[2].1, p[3].0, p[3].1, mp, ml, n, &$0) }
            }
        }
    }

    /// Verify a blind signature over messages + committedMessages using secretProverBlind.
    static func verifyBlindSign(pk: [UInt8], signature: [UInt8], header: [UInt8],
                               messages: [[UInt8]], committed: [[UInt8]], secretProverBlind: [UInt8]) throws -> Bool {
        try withMsgArrays(messages) { mp, ml, mn in
            try withMsgArrays(committed) { cm, cl, cn in
                try withPtrs([pk, signature, header, secretProverBlind]) { p in
                    try verified(cipherbird_bbs_verify_blind_sign(p[0].0, p[0].1, p[1].0, p[1].1, p[2].0, p[2].1,
                        mp, ml, mn, cm, cl, cn, p[3].0, p[3].1))
                }
            }
        }
    }


    /// Deterministically map (msg, dst) to canonical scalar in [0, r). Use for a
    /// stable per-holder nym seed: nymSeed = hashToScalar(memberSecret, dst).
    static func hashToScalar(msg: [UInt8], dst: [UInt8]) throws -> [UInt8] {
        try withPtrs([msg, dst]) { p in
            try buffer { cipherbird_bbs_hash_to_scalar(p[0].0, p[0].1, p[1].0, p[1].1, &$0) }
        }
    }

    /// A fresh cryptographically-random canonical scalar in [0, r) (32 bytes BE).
    static func randomScalar() throws -> [UInt8] {
        try buffer { cipherbird_bbs_random_scalar(&$0) }
    }
}

func nymHexToBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); out.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return out
}

do { try checked(cipherbird_init()) } catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
print("CipherBird \(String(cString: cipherbird_version())) - BBS pseudonyms + blind issuance (Swift)")
var pass = 0, fail = 0
func ck(_ n: String, _ ok: Bool) { print("  \(ok ? "ok  " : "FAIL") \(n)"); ok ? (pass += 1) : (fail += 1) }

/// The status a throwing step failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}


do {
    let sk = nymHexToBytes("60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc")
    let pk = nymHexToBytes("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c")
    let header = nymHexToBytes("11223344556677889900aabbccddeeff")
    let ph = nymHexToBytes("bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501")
    let ctx = nymHexToBytes("bbb4750cdce6d2122bb4c4f039b6ad5a79f028eb448013a38636a95d63af360a")
    let entropy = nymHexToBytes("3d40961fce6c09eec24a371322732932503b458d7a4cf7891bdaa765b30027c5")
    let proverNym = nymHexToBytes("1234000000000000000000000000000000000000000000000000000000000000")

    let signer: [[UInt8]] = [[0xaa], [0xbb, 0xbb]]
    let committed: [[UInt8]] = [[0xcc, 0xcc, 0xcc], [0xdd]]
    let nyms = [proverNym]

    let (cwp, blind) = try BbsNym.commitWithNym(committed: committed, proverNyms: nyms)
    ck("commitWithNym (blind == 32 B)", !cwp.isEmpty && blind.count == 32)

    let sig = try BbsNym.blindSignWithNym(sk: sk, pk: pk, commitmentWithProof: cwp, header: header,
                                          messages: signer, signerNymEntropy: entropy, lengthNymVector: 1)
    ck("blindSignWithNym (80-byte sig)", sig.count == 80)

    let nymSecrets = try BbsNym.finalizeNymSecrets(proverNyms: nyms, signerNymEntropy: entropy)
    ck("finalizeNymSecrets (32 B)", nymSecrets.count == 32)
    let ns = [nymSecrets]

    let (proof, pseudonym) = try BbsNym.proofGenWithPseudonym(pk: pk, signature: sig, header: header, ph: ph,
        contextId: ctx, signerMessages: signer, committedMessages: committed, secretProverBlind: blind,
        nymSecrets: ns, disclosedSignerIndexes: [0, 1], disclosedCommittedIndexes: [0, 1])
    ck("proofGenWithPseudonym (pseudonym == 48 B)", !proof.isEmpty && pseudonym.count == 48)
    ck("pseudonym matches calculatePseudonym", try pseudonym == BbsNym.calculatePseudonym(contextId: ctx, nymSecrets: ns))

    let dm: [[UInt8]] = [[0xaa], [0xbb, 0xbb], [0xcc, 0xcc, 0xcc], [0xdd]]
    ck("proofVerifyWithPseudonym = VALID",
       try BbsNym.proofVerifyWithPseudonym(pk: pk, proof: proof, header: header, ph: ph, contextId: ctx,
           pseudonym: pseudonym, L: 2, lengthNymVector: 1, disclosedMessages: dm, disclosedIndexes: [0, 1, 3, 4]))

    let badctx = nymHexToBytes("aab4750cdce6d2122bb4c4f039b6ad5a79f028eb448013a38636a95d63af360a")
    ck("wrong-context proof rejected",
       !(try BbsNym.proofVerifyWithPseudonym(pk: pk, proof: proof, header: header, ph: ph, contextId: badctx,
           pseudonym: pseudonym, L: 2, lengthNymVector: 1, disclosedMessages: dm, disclosedIndexes: [0, 1, 3, 4])))

    let signer2: [[UInt8]] = [Array("age>=18".utf8), Array("region=EU".utf8)]
    let committed2: [[UInt8]] = [Array("ssn=123".utf8), Array("dob=1990".utf8)]
    let (cwp2, blind2) = try BbsNym.blindCommit(committed: committed2)
    ck("blindCommit (blind == 32 B)", !cwp2.isEmpty && blind2.count == 32)
    let sig2 = try BbsNym.blindSign(sk: sk, pk: pk, commitmentWithProof: cwp2, header: header, messages: signer2)
    ck("blindSign (80-byte sig)", sig2.count == 80)
    ck("verifyBlindSign = VALID",
       try BbsNym.verifyBlindSign(pk: pk, signature: sig2, header: header, messages: signer2,
           committed: committed2, secretProverBlind: blind2))
    var badBlind = blind2
    badBlind[0] ^= 1
    ck("wrong blind rejected",
       !(try BbsNym.verifyBlindSign(pk: pk, signature: sig2, header: header, messages: signer2,
           committed: committed2, secretProverBlind: badBlind)))
    let badSk = failure { _ = try BbsNym.blindSign(sk: [1, 2, 3], pk: pk, commitmentWithProof: cwp2, header: header, messages: signer2) }
    ck("short signer key is E_ARGUMENT", badSk == CIPHERBIRD_E_ARGUMENT)

    let htsMsg = nymHexToBytes("9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02")
    let htsDst = nymHexToBytes("4242535f424c53313233383147315f584d443a5348412d3235365f535357555f524f5f4832475f484d32535f4832535f")
    let scalar = try BbsNym.hashToScalar(msg: htsMsg, dst: htsDst)
    ck("hashToScalar KAT (D.2.3)",
       scalar == nymHexToBytes("0f90cbee27beb214e6545becb8404640d3612da5d6758dffeccd77ed7169807c"))
    let rs1 = try BbsNym.randomScalar(), rs2 = try BbsNym.randomScalar()
    ck("randomScalar distinct 32-byte", rs1.count == 32 && rs1 != rs2)
} catch { fail += 1; print("  FAIL threw: \(error)") }

print("\n\(pass) passed, \(fail) failed - BBS pseudonyms \(fail == 0 ? "OK" : "FAILED")")
exit(fail == 0 ? 0 : 1)
