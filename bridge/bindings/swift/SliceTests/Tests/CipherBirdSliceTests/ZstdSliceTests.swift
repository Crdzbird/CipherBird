import CipherBirdC
import XCTest

/// cipherbird_zstd_decompress on the slice the test host loads, against every
/// vector of tests/vectors/zstd/vectors.json (linked into Fixtures): frames
/// from the reference zstd tool, crafted refusals with two decompression
/// bombs, and the zstd chunks of ojo's cipherpack golden files.
final class ZstdSliceTests: XCTestCase {
    override func setUp() {
        super.setUp()
        XCTAssertEqual(cipherbird_init(), CIPHERBIRD_OK)
    }

    /// The v4 status a vector's result name stands for, as tests/test_zstd.cpp maps it.
    private func status(ofResult result: String) -> CryptoStatus {
        switch result {
        case "ok": return CIPHERBIRD_OK
        case "argument": return CIPHERBIRD_E_ARGUMENT
        case "malformed", "no_content_size", "trailing_data", "frame_count": return CIPHERBIRD_E_FORMAT
        case "too_large": return CIPHERBIRD_E_LIMIT
        case "dictionary": return CIPHERBIRD_E_UNAVAILABLE
        case "internal": return CIPHERBIRD_E_NOMEM
        default: return -1
        }
    }

    func testEveryVector() throws {
        let data = try Data(contentsOf: fixture("zstd_vectors", "json"))
        let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vectors = try XCTUnwrap(doc["vectors"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(vectors.count, 40)
        for vector in vectors {
            let name = try XCTUnwrap(vector["name"] as? String)
            let frame = try bytes(XCTUnwrap(vector["frame"] as? String))
            let maxOutput = try XCTUnwrap(vector["max_output"] as? Int)
            let flags = try XCTUnwrap(vector["flags"] as? Int)
            let want = status(ofResult: try XCTUnwrap(vector["result"] as? String))
            var out = CryptoBuffer()
            let code = frame.withUnsafeBufferPointer {
                cipherbird_zstd_decompress($0.baseAddress, $0.count, maxOutput, UInt32(flags), &out)
            }
            XCTAssertEqual(code, want, name)
            if code == CIPHERBIRD_OK {
                let output = contents(out)
                XCTAssertEqual(output.count, vector["output_len"] as? Int, name)
                let digest = try output.withUnsafeBufferPointer { o in
                    try take { cipherbird_sha256(o.baseAddress, o.count, &$0) }
                }
                XCTAssertEqual(hex(digest), vector["output_sha256"] as? String, name)
                cipherbird_buffer_free(&out)
                continue
            }
            XCTAssertNil(out.data, name)
            XCTAssertEqual(out.len, 0, name)
            XCTAssertFalse(String(cString: cipherbird_last_error()).isEmpty, name)
        }
    }

    func testFlagsKeepTheirValues() {
        XCTAssertEqual(CIPHERBIRD_ZSTD_ONE_FRAME, 1)
        XCTAssertEqual(CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE, 2)
    }
}
