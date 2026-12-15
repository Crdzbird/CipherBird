// swift-tools-version: 5.10
import PackageDescription

/// The macOS SwiftUI demo of the CipherBird engine, over the raw C ABI.
///
/// It links a locally built framework: `./scripts/ios/build_all.sh` (run
/// from the repository root) writes `CipherBird.xcframework` there, with
/// the module `CipherBirdC`. The demo is macOS only (NavigationSplitView,
/// NSOpenPanel). Apps should depend on the package at the repository root
/// instead and `import CipherBirdKit`; see `Sources/CipherBirdKit/README.md`.
/// The `CipherBirdC` product exposes the framework to `SliceTests`. The
/// demo links with an `@loader_path` run path so `swift run CipherBirdDemo`
/// finds the framework SwiftPM copies next to it.
let package = Package(
    name: "CipherBird",
    platforms: [
        .iOS(.v15),
        .macOS(.v14),
        .watchOS(.v10),
    ],
    products: [
        .library(name: "CipherBirdC", targets: ["CipherBirdC"]),
    ],
    targets: [
        .binaryTarget(
            name: "CipherBirdC",
            path: "../../../CipherBird.xcframework"
        ),
        .executableTarget(
            name: "CipherBirdDemo",
            dependencies: ["CipherBirdC"],
            path: "Sources/CipherBirdDemo",
            linkerSettings: [.unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@loader_path"])]
        ),
    ]
)
