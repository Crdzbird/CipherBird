/// Verifies the Phase 1-4 stego, FEC and analysis functions from Swift through
/// the C ABI (v4) bridging header (cipherbird_c.h). Exits non-zero on any failure.
///
///     swiftc -import-objc-header bridge/cipherbird_c.h bridge/bindings/swift/cli/phase4_verify.swift \
///            -L build/release -lcipherbird_c -o build/phase4_verify
///     DYLD_LIBRARY_PATH=build/release ./build/phase4_verify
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

var failures = 0
func check(_ ok: Bool, _ label: String) {
    print("\(ok ? "  ok  " : " FAIL ") \(label)")
    if !ok { failures += 1 }
}

/// Runs one group of checks; a CipherBirdError inside it counts as a failure.
func group(_ label: String, _ body: () throws -> Void) {
    do { try body() } catch {
        print(" FAIL \(label): \(error)")
        failures += 1
    }
}

/// The status a call failed with, or CIPHERBIRD_OK if it did not throw.
func failure(_ body: () throws -> Void) -> CryptoStatus {
    do { try body() } catch let e as CipherBirdError { return e.status } catch { return CIPHERBIRD_E_INTERNAL }
    return CIPHERBIRD_OK
}

func statusName(_ s: CryptoStatus) -> String { String(cString: cipherbird_status_name(s)) }

func noisePpm(_ path: String, _ w: Int, _ h: Int, _ seed: UInt32) {
    var s = seed == 0 ? 1 : seed
    var d = Data("P6\n\(w) \(h)\n255\n".utf8)
    d.reserveCapacity(d.count + w * h * 3)
    for _ in 0..<(w * h * 3) {
        s ^= s << 13; s ^= s >> 17; s ^= s << 5
        d.append(UInt8(s & 0xFF))
    }
    try? d.write(to: URL(fileURLWithPath: path))
}

do {
    try checked(cipherbird_init())
} catch {
    FileHandle.standardError.write(Data("error: \(error)\n".utf8))
    exit(1)
}
let dir = NSTemporaryDirectory() + "cl_p4_swift_\(getpid())/"
try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
let key = [UInt8](repeating: 0x5a, count: 32)

check(cipherbird_abi_version() >> 16 == 4, "ABI major is 4")

group("keyed stego") {
    let cover = dir + "c1.ppm", out = dir + "o1.ppm"
    noisePpm(cover, 256, 256, 0xC0FFEE)
    let payload = Array("keyed stego via Swift".utf8)
    try checked(cipherbird_stego_embed_keyed(cover, payload, payload.count, out, key, key.count))
    check(true, "keyed embed")
    let got = try buffer { cipherbird_stego_extract_keyed(out, key, key.count, &$0) }
    check(got == payload, "keyed stego round-trip")
    let wrong = [UInt8](repeating: 0x99, count: 32)
    let s = failure { _ = try buffer { cipherbird_stego_extract_keyed(out, wrong, wrong.count, &$0) } }
    check(s != CIPHERBIRD_OK, "keyed stego wrong-key rejected (\(statusName(s)): \(String(cString: cipherbird_last_error())))")
}

group("always-encrypt") {
    let cover = dir + "c2.ppm", out = dir + "o2.ppm"
    noisePpm(cover, 256, 256, 0xBEEF)
    let secret = Array("never in the clear".utf8)
    try checked(cipherbird_stego_embed_encrypted(cover, secret, secret.count, out, key, key.count))
    check(true, "embed_encrypted")
    let got = try buffer { cipherbird_stego_extract_decrypt(out, key, key.count, &$0) }
    check(got == secret, "always-encrypt round-trip")
    let wrong = [UInt8](repeating: 0x77, count: 32)
    let s = failure { _ = try buffer { cipherbird_stego_extract_decrypt(out, wrong, wrong.count, &$0) } }
    check(s != CIPHERBIRD_OK, "always-encrypt wrong-key rejected (\(statusName(s)): \(String(cString: cipherbird_last_error())))")
}

group("PhysicalSeal") {
    let km = dir + "k3.ppm", cover = dir + "c3.ppm", out = dir + "o3.ppm"
    noisePpm(km, 64, 64, 0xABCDEF); noisePpm(cover, 256, 256, 0x123456)
    let msg = Array("the photo is the key".utf8), aad = Array("swift-ctx".utf8)
    try checked(cipherbird_physical_seal(km, msg, msg.count, aad, aad.count, cover, out))
    check(true, "physical_seal")
    let got = try buffer { cipherbird_physical_open(km, aad, aad.count, out, &$0) }
    check(got == msg, "PhysicalSeal round-trip")
}

group("FEC") {
    let data: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF]
    for scheme in Int32(1)...3 {
        var enc = try buffer { cipherbird_fec_encode(data, data.count, scheme, &$0) }
        enc[0] ^= 0x40
        let dec = try buffer { cipherbird_fec_decode(enc, enc.count, scheme, data.count, &$0) }
        check(dec == data, "FEC scheme \(scheme) corrects a single flip")
    }
    let s = failure { _ = try buffer { cipherbird_fec_encode(data, data.count, 99, &$0) } }
    check(s == CIPHERBIRD_E_ARGUMENT, "FEC unknown scheme raises CIPHERBIRD_E_ARGUMENT (\(statusName(s)))")
}

group("analysis") {
    let cover = dir + "a.ppm", stego = dir + "as.ppm"
    noisePpm(cover, 128, 128, 0x99)
    var insp = CryptoFileInspection()
    try checked(cipherbird_stego_inspect(cover, &insp))
    let parses = insp.parses != 0, ext = insp.ext_matches != 0, w = insp.width
    cipherbird_file_inspection_free(&insp)
    check(parses && ext && w == 128, "inspect valid PPM")

    let d1 = try buffer { cipherbird_stego_content_digest(cover, &$0) }
    if let fh = FileHandle(forWritingAtPath: cover) { fh.seekToEndOfFile(); fh.write(Data([0])); fh.closeFile() }
    let d2 = try buffer { cipherbird_stego_content_digest(cover, &$0) }
    check(d1 != d2, "content digest changes on tamper")

    noisePpm(cover, 128, 128, 0x99)
    let hi = Array("hi".utf8)
    try checked(cipherbird_stego_embed(cover, hi, hi.count, stego))
    var rep = CryptoHiddenDataReport()
    try checked(cipherbird_stego_detect_hidden(stego, &rep))
    let payload = rep.cipherbird_payload != 0
    let note = rep.note.map { String(cString: $0) } ?? ""
    cipherbird_hidden_data_report_free(&rep)
    check(payload && !note.isEmpty, "detect unkeyed payload + honesty note")
}

group("ImageFactorSeal") {
    let img = dir + "ref.ppm", cover = dir + "ifs_cover.ppm", out = dir + "ifs_out.ppm"
    noisePpm(img, 64, 64, 0xFEED); noisePpm(cover, 256, 256, 0xCAFE)
    let seed = [UInt8](repeating: 0x42, count: 32)
    let msg = Array("image is the second factor".utf8)
    try checked(cipherbird_image_factor_seal(seed, seed.count, img, msg, msg.count, nil, 0, cover, out))
    check(true, "image_factor_seal")
    let got = try buffer { cipherbird_image_factor_open(seed, seed.count, img, nil, 0, out, &$0) }
    check(got == msg, "ImageFactorSeal round-trip")
    let other = dir + "ref2.ppm"; noisePpm(other, 64, 64, 0xBEEF)
    let s = failure { _ = try buffer { cipherbird_image_factor_open(seed, seed.count, other, nil, 0, out, &$0) } }
    check(s != CIPHERBIRD_OK, "ImageFactorSeal wrong-image rejected (\(statusName(s)): \(String(cString: cipherbird_last_error())))")
}

group("HpkeStegoSeal") {
    let cover = dir + "hss_cover.ppm", out = dir + "hss_out.ppm"
    noisePpm(cover, 256, 256, 0x4321)
    let (pk, sk) = try keyPair { cipherbird_hpke_keygen(&$0) }
    let info = Array("session".utf8), msg = Array("one session keys both".utf8)
    let enc = try buffer {
        cipherbird_hpke_stego_seal(pk, pk.count, msg, msg.count, nil, 0, info, info.count, cover, out, &$0)
    }
    let got = try buffer {
        cipherbird_hpke_stego_open(sk, sk.count, enc, enc.count, nil, 0, info, info.count, out, &$0)
    }
    check(got == msg, "HpkeStegoSeal round-trip")
    let (_, sk2) = try keyPair { cipherbird_hpke_keygen(&$0) }
    let s = failure {
        _ = try buffer { cipherbird_hpke_stego_open(sk2, sk2.count, enc, enc.count, nil, 0, info, info.count, out, &$0) }
    }
    check(s != CIPHERBIRD_OK, "HpkeStegoSeal wrong-recipient rejected (\(statusName(s)): \(String(cString: cipherbird_last_error())))")
}

group("HMAC-DRBG") {
    let seed = [UInt8](repeating: 0x01, count: 32), perso = Array("beacon".utf8)
    let h1 = try handle { cipherbird_drbg_instantiate(seed, seed.count, nil, 0, perso, perso.count, &$0) }
    defer { cipherbird_drbg_free(h1) }
    let h2 = try handle { cipherbird_drbg_instantiate(seed, seed.count, nil, 0, perso, perso.count, &$0) }
    defer { cipherbird_drbg_free(h2) }
    let a = try buffer { cipherbird_drbg_generate(h1, 64, nil, 0, &$0) }
    let b = try buffer { cipherbird_drbg_generate(h1, 64, nil, 0, &$0) }
    check(a != b, "DRBG successive blocks differ")
    check(a == (try buffer { cipherbird_drbg_generate(h2, 64, nil, 0, &$0) }), "DRBG reproducible from same seed")
    let short: [UInt8] = [1, 2, 3]
    var bad: OpaquePointer? = nil
    let s = cipherbird_drbg_instantiate(short, short.count, nil, 0, nil, 0, &bad)
    check(s == CIPHERBIRD_E_ARGUMENT && bad == nil,
          "DRBG short-entropy raises CIPHERBIRD_E_ARGUMENT (\(statusName(s)))")
}

group("Fortuna") {
    let h = try handle { cipherbird_fortuna_new(&$0) }
    defer { cipherbird_fortuna_free(h) }
    let s = failure { _ = try buffer { cipherbird_fortuna_generate(h, 32, &$0) } }
    check(s != CIPHERBIRD_OK, "Fortuna unseeded generate rejected (\(statusName(s)))")
    for i in 0..<40 {
        let d = [UInt8](repeating: UInt8(i & 0xFF), count: 16)
        try checked(cipherbird_fortuna_add_entropy(h, UInt8(i & 7), d, d.count))
    }
    try checked(cipherbird_fortuna_reseed(h))
    check(cipherbird_fortuna_reseed_count(h) >= 1, "Fortuna reseed count advances")
    check((try buffer { cipherbird_fortuna_generate(h, 64, &$0) }).count == 64, "Fortuna generate after seeding")
}

group("assess_file_health") {
    let good = dir + "good.ppm"; noisePpm(good, 128, 128, 0x1357)
    var h = CryptoHealthReport()
    try checked(cipherbird_entropy_assess_file_health(good, 0, &h))
    check(h.min_entropy_per_byte > 1.0 && h.rct_passed != 0 && h.apt_passed != 0,
          "assess_file_health: noise carrier healthy")
    cipherbird_health_report_free(&h)
    let flat = dir + "flat.ppm"
    var body = Array("P6\n64 64\n255\n".utf8); body.append(contentsOf: [UInt8](repeating: 0, count: 64 * 64 * 3))
    try? Data(body).write(to: URL(fileURLWithPath: flat))
    var hf = CryptoHealthReport()
    let s = cipherbird_entropy_assess_file_health(flat, 0, &hf)
    check(s != CIPHERBIRD_OK || !(hf.min_entropy_per_byte >= 1.0 && hf.rct_passed != 0 && hf.apt_passed != 0),
          "assess_file_health: constant carrier flagged")
    cipherbird_health_report_free(&hf)
}

try? FileManager.default.removeItem(atPath: dir)
print(failures == 0 ? "ALL PASS" : "\(failures) FAILURE(S)")
exit(failures == 0 ? 0 : 1)
