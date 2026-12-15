import Foundation

/// What a library must offer to run the flow-* workflows of bench/README.md.
protocol FlowStack: Sendable {
    static var lib: String { get }
    var version: String { get }
    var notes: String { get }

    /// Argon2id of `password`, or nil when the library has none.
    func derive(_ password: String, _ salt: [UInt8]) throws -> [UInt8]?
    func seal(_ key: [UInt8], _ message: [UInt8]) throws -> [UInt8]
    func open(_ key: [UInt8], _ sealed: [UInt8]) throws -> [UInt8]
    func sha256(_ message: [UInt8]) -> [UInt8]
    func sign(_ message: [UInt8]) throws -> [UInt8]
    func verify(_ message: [UInt8], _ signature: [UInt8]) -> Bool
    func encaps() throws -> (ct: [UInt8], key: [UInt8])
    func decaps(_ ct: [UInt8]) throws -> [UInt8]
    func signP256(_ message: [UInt8]) throws -> [UInt8]
    func verifyP256(_ message: [UInt8], _ signature: [UInt8]) throws -> Bool
}

/// The workflows, written once for every `FlowStack`; bench/core/src/flows.hpp is the reference.
struct Flows<S: FlowStack>: @unchecked Sendable {
    private static var leaf: Int { 64 }
    private static var leaves: Int { 1024 }
    private static var chunk: Int { 65_536 }
    private static var threads: Int { 8 }
    private static var requestsPerThread: Int { 64 }
    private static var zeroRoot: String { "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220" }

    let stack: S
    private let key = Bench.random(32)
    private let salt = Bench.random(16)
    private let message = Bench.random(1024)
    private let token = Bench.random(256)

    init(_ stack: S) { self.stack = stack }

    /// Aborts unless the stack's round trips hold and its tree root is the known one.
    func check() throws {
        let name = S.lib
        Checks.require(try stack.open(key, stack.seal(key, message)) == message, "\(name) flow seal and open")
        let e = try stack.encaps()
        Checks.require(try stack.decaps(e.ct) == e.key, "\(name) flow kem sides agree")
        Checks.knownAnswer(root([UInt8](repeating: 0, count: Self.leaves * Self.leaf)), Self.zeroRoot, "\(name) flow merkle root")
    }

    /// Times every workflow the stack can run.
    func run(_ b: Bench) throws {
        func time(_ op: String, _ size: Int, per: Int = 1, _ body: () throws -> Int) rethrows {
            try b.measure(S.lib, stack.version, op, size, stack.notes, per: per, body)
        }
        try time("flow-signed-message", message.count) { try signedMessage() }
        try time("flow-pq-message", message.count) { try pqMessage() }
        try time("flow-token-es256", token.count) {
            let sig = try stack.signP256(token)
            Checks.require(try stack.verifyP256(token, sig), "flow-token-es256")
            return Int(sig[0])
        }
        if try stack.derive(Checks.password, salt) != nil {
            let file = Bench.random(1_048_576)
            try time("flow-password-file", file.count) { try passwordFile(file) }
        }
        let data = Bench.random(16 * 1_048_576)
        try time("flow-encrypted-backup", data.count) { try backup(data) }
        let records = Bench.random(Self.leaves * Self.leaf)
        time("flow-merkle-tree", records.count) { Int(root(records)[0]) }
        let request = try stack.seal(key, message)
        time("flow-parallel-api", message.count, per: Self.threads * Self.requestsPerThread) { serve(request) }
    }

    private func signedMessage() throws -> Int {
        let sealed = try stack.seal(key, message)
        let sig = try stack.sign(sealed)
        Checks.require(stack.verify(sealed, sig), "flow-signed-message")
        return Int(try stack.open(key, sealed)[0])
    }

    private func pqMessage() throws -> Int {
        let e = try stack.encaps()
        let sealed = try stack.seal(e.key, message)
        let sig = try stack.sign(sealed)
        Checks.require(stack.verify(sealed, sig), "flow-pq-message")
        return Int(try stack.open(stack.decaps(e.ct), sealed)[0])
    }

    private func passwordFile(_ file: [UInt8]) throws -> Int {
        let sealed = try stack.seal(stack.derive(Checks.password, salt)!, file)
        let back = try stack.open(stack.derive(Checks.password, salt)!, sealed)
        Checks.require(back.count == file.count, "flow-password-file")
        return Int(back[0])
    }

    private func backup(_ data: [UInt8]) throws -> Int {
        var archive: [UInt8] = [], restored: [UInt8] = []
        archive.reserveCapacity(data.count + data.count / Self.chunk * 64)
        restored.reserveCapacity(data.count)
        for at in stride(from: 0, to: data.count, by: Self.chunk) {
            archive += try stack.seal(key, Array(data[at..<at + Self.chunk]))
        }
        let sig = try stack.sign(stack.sha256(archive))
        Checks.require(stack.verify(stack.sha256(archive), sig), "flow-encrypted-backup")
        let step = archive.count / (data.count / Self.chunk)
        for at in stride(from: 0, to: archive.count, by: step) {
            restored += try stack.open(key, Array(archive[at..<at + step]))
        }
        Checks.require(restored.count == data.count, "flow-encrypted-backup restores")
        return Int(restored[0])
    }

    private func root(_ records: [UInt8]) -> [UInt8] {
        var level: [UInt8] = []
        level.reserveCapacity(records.count / 2)
        for at in stride(from: 0, to: records.count, by: Self.leaf) { level += stack.sha256(Array(records[at..<at + Self.leaf])) }
        while level.count > 32 {
            var next: [UInt8] = []
            next.reserveCapacity(level.count / 2)
            for at in stride(from: 0, to: level.count, by: 64) { next += stack.sha256(Array(level[at..<at + 64])) }
            level = next
        }
        return level
    }

    /// Answers `requestsPerThread` requests on each of `threads` threads.
    private func serve(_ request: [UInt8]) -> Int {
        let group = DispatchGroup()
        for _ in 0..<Self.threads {
            group.enter()
            Thread.detachNewThread {
                for _ in 0..<Self.requestsPerThread { Checks.require((try? answer(request)) != nil, "flow-parallel-api") }
                group.leave()
            }
        }
        group.wait()
        return 1
    }

    private func answer(_ request: [UInt8]) throws -> Int {
        let body = try stack.open(key, request)
        let digest = stack.sha256(body)
        let sig = try stack.sign(stack.seal(key, body))
        return Int(digest[0] ^ sig[0])
    }
}
