// swift-tools-version: 5.9
import PackageDescription

let version = "2.1.0"

/// The engine: the attested CipherBird.xcframework of the release named by
/// version. Set CIPHERBIRD_XCFRAMEWORK to an xcframework path relative to
/// this directory to build and test against a local one instead, for example
/// bridge/bindings/cipherbird/ios/cipherbird/CipherBird.xcframework.
let engine: Target = Context.environment["CIPHERBIRD_XCFRAMEWORK"].map {
    .binaryTarget(name: "CipherBird", path: $0)
} ?? .binaryTarget(
            name: "CipherBird",
            url: "https://github.com/Crdzbird/CipherBird/releases/download/v\(version)/CipherBird.xcframework.zip",
            checksum: "b6372ce0c682e60f002f372a41f85cd1f84ab097b463f22c300f17b6b366bb42"
        )

let package = Package(
    name: "CipherBird",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(name: "CipherBird", targets: ["CipherBirdKit"]),
    ],
    targets: [
        engine,
        .target(
            name: "CipherBirdKit",
            dependencies: ["CipherBird"],
            exclude: ["README.md", "CHANGELOG.md"]
        ),
        .executableTarget(
            name: "CipherBirdKitExample",
            dependencies: ["CipherBirdKit"]
        ),
        .testTarget(
            name: "CipherBirdKitTests",
            dependencies: ["CipherBirdKit"],
            path: "tests/swift/CipherBirdKitTests",
            resources: [.copy("Fixtures")]
        ),
    ]
)
