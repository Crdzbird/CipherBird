import Foundation

/// The Swift harness: checks every library, then times CipherBird through
/// its C ABI and CryptoKit. Arguments: quick|full and the output path.
let args = CommandLine.arguments
CipherBirdC.check(cipherbird_init())
let abi = cipherbird_abi_version()
let cbVersion = "C ABI \(abi >> 16).\(abi & 0xffff) (engine \(String(cString: cipherbird_version())))"
let os = ProcessInfo.processInfo.operatingSystemVersion
let ckVersion = "macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
let needed = UInt32(CIPHERBIRD_FEATURE_CLASSIC | CIPHERBIRD_FEATURE_BLAKE3 | CIPHERBIRD_FEATURE_PQ
    | CIPHERBIRD_FEATURE_HYBRID | CIPHERBIRD_FEATURE_BLS | CIPHERBIRD_FEATURE_SECP256K1 | CIPHERBIRD_FEATURE_P256)
Checks.require(CipherBirdC.has(needed), "the engine has every family this harness times")

let cbSymmetric = CipherBirdSymmetric(version: cbVersion)
let cbAsymmetric = CipherBirdAsymmetric(version: cbVersion)
let ckSymmetric = CryptoKitSymmetric(version: ckVersion)
let ckAsymmetric = CryptoKitAsymmetric(version: ckVersion)
cbSymmetric.check()
cbAsymmetric.check()
try ckSymmetric.check()
try ckAsymmetric.check()
let cbFlows = Flows(CipherBirdFlows(version: cbVersion))
let ckFlows = Flows(try CryptoKitFlows(version: ckVersion))
try cbFlows.check()
try ckFlows.check()
FileHandle.standardError.write("correctness checks passed\n".data(using: .ascii)!)

let bench = try Bench(quick: args[1] == "quick", path: args[2])
cbSymmetric.run(bench)
cbAsymmetric.run(bench)
try ckSymmetric.run(bench)
try ckAsymmetric.run(bench)
try cbFlows.run(bench)
try ckFlows.run(bench)
FileHandle.standardError.write("sink \(bench.sink)\n".data(using: .ascii)!)
