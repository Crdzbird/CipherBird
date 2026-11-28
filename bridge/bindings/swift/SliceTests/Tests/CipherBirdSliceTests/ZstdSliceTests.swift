import CipherBirdC
import XCTest

/// cipherbird_zstd_decompress on the slice the test host loads, against every
/// vector of tests/vectors/zstd/vectors.json (linked into Fixtures): frames
/// from the reference zstd tool, crafted refusals with two decompression
/// bombs, and the zstd chunks of ojo's cipherpack golden files.
final class ZstdSliceTests: XCTestCase {
    override func setUp() {
        super.setUp()
        XCTAssertEqual(cipherbird_init(), 0)
    }

    func testEveryVector() throws {
        let data = try Data(contentsOf: fixture("zstd_vectors", "json"))
        let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let codes = try XCTUnwrap(doc["codes"] as? [String: Int])
        let vectors = try XCTUnwrap(doc["vectors"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(vectors.count, 40)
        for vector in vectors {
            let name = try XCTUnwrap(vector["name"] as? String)
            let frame = try bytes(XCTUnwrap(vector["frame"] as? String))
            let maxOutput = try XCTUnwrap(vector["max_output"] as? Int)
            let flags = try XCTUnwrap(vector["flags"] as? Int)
            let want = try XCTUnwrap(codes[XCTUnwrap(vector["result"] as? String)])
            var out = CryptoBuffer(data: nil, len: 0)
            let code = frame.withUnsafeBufferPointer {
                cipherbird_zstd_decompress($0.baseAddress, $0.count, maxOutput, UInt32(flags), &out)
            }
            XCTAssertEqual(Int(code), want, name)
            if code == CIPHERBIRD_ZSTD_OK {
                let output = contents(out)
                XCTAssertEqual(output.count, vector["output_len"] as? Int, name)
                var digest = output.withUnsafeBufferPointer { cipherbird_sha256($0.baseAddress, $0.count) }
                XCTAssertEqual(try hex(take(&digest)), vector["output_sha256"] as? String, name)
                cipherbird_buffer_free(&out)
            } else {
                XCTAssertNil(out.data, name)
                XCTAssertEqual(out.len, 0, name)
            }
        }
    }

    func testFlagsAndCodesKeepTheirValues() {
        XCTAssertEqual(CIPHERBIRD_ZSTD_ONE_FRAME, 1)
        XCTAssertEqual(CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE, 2)
        XCTAssertEqual(CIPHERBIRD_ZSTD_ERR_TOO_LARGE, -3)
        XCTAssertEqual(CIPHERBIRD_ZSTD_ERR_FRAME_COUNT, -6)
    }
}
