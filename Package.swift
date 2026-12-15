// swift-tools-version: 5.9
import PackageDescription

let version = "2.0.0"

let package = Package(
    name: "CipherBird",
    platforms: [
        .iOS(.v15),
        .macOS(.v14),
    ],
    products: [
        .library(name: "CipherBird", targets: ["CipherBird"]),
    ],
    targets: [
        .binaryTarget(
            name: "CipherBird",
            url: "https://github.com/Crdzbird/CipherBird/releases/download/v\(version)/CipherBird.xcframework.zip",
            checksum: "16aa19b25caeccd24a17573bb5e98e03f597b8168255c65ca27d9a06b3f33b1b"
        ),
    ]
)
