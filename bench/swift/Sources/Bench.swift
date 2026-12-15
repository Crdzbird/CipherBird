import Foundation

/// Times operations by the rules of bench/README.md (warm up, then batches
/// until the time is up and at least five batches ran, median batch) and
/// writes one JSON line per result.
final class Bench {
    private static let minBatches = 5

    private let warmupNs: UInt64
    private let durationNs: UInt64
    private let batchNs: Double
    private let output: FileHandle
    private(set) var sink = 0

    /// A bench writing to `path`; quick mode spends about 0.1 s per operation.
    init(quick: Bool, path: String) throws {
        warmupNs = quick ? 20_000_000 : 200_000_000
        durationNs = quick ? 80_000_000 : 1_000_000_000
        batchNs = quick ? 10e6 : 100e6
        let url = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: path, contents: nil)
        output = try FileHandle(forWritingTo: url)
    }

    /// Monotonic nanoseconds.
    static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }

    /// Fresh random bytes from the platform CSPRNG.
    static func random(_ n: Int) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: n)
        precondition(SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess, "SecRandomCopyBytes failed")
        return b
    }

    /// Steps a nonce as a little-endian counter, so no key and nonce pair repeats.
    static func next(_ nonce: inout [UInt8]) {
        for i in nonce.indices {
            nonce[i] &+= 1
            if nonce[i] != 0 { return }
        }
    }

    /// Times `body`, which performs the operation `per` times, and writes its record.
    func measure(_ lib: String, _ version: String, _ op: String, _ size: Int, _ notes: String, per: Int = 1,
                 _ body: () throws -> Int) rethrows {
        let start = Bench.now()
        var warm = 0
        while Bench.now() - start < warmupNs {
            sink &+= try body()
            warm += 1
        }
        let estimate = Double(Bench.now() - start) / Double(warm)
        let iters = max(1, Int((batchNs / estimate).rounded()))
        var perOp: [Double] = []
        let begin = Bench.now()
        while Bench.now() - begin < durationNs || perOp.count < Bench.minBatches {
            let t0 = Bench.now()
            for _ in 0..<iters { sink &+= try body() }
            perOp.append(Double(Bench.now() - t0) / Double(iters))
        }
        write(lib, version, op, size, iters * per, Bench.median(perOp) / Double(per), notes)
    }

    private static func median(_ values: [Double]) -> Double {
        let v = values.sorted()
        let m = v.count / 2
        return v.count % 2 == 1 ? v[m] : (v[m - 1] + v[m]) / 2
    }

    private func write(_ lib: String, _ version: String, _ op: String, _ size: Int, _ iters: Int,
                       _ ns: Double, _ notes: String) {
        let mb = size == 0 ? "null" : String(format: "%.3f", Double(size) / ns * 1000)
        let line = "{\"harness\":\"swift\",\"lang\":\"swift\",\"lib\":\(quote(lib)),\"lib_version\":\(quote(version)),"
            + "\"op\":\(quote(op)),\"size\":\(size),\"iters\":\(iters),\"ns_per_op\":\(String(format: "%.3f", ns)),"
            + "\"mb_per_s\":\(mb),\"notes\":\(quote(notes))}\n"
        output.write(line.data(using: .ascii)!)
        let label = lib.padding(toLength: 12, withPad: " ", startingAt: 0) + " "
            + op.padding(toLength: 28, withPad: " ", startingAt: 0)
        FileHandle.standardError.write((label + String(format: " %8d %14.1f ns\n", size, ns)).data(using: .ascii)!)
    }

    private func quote(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}
