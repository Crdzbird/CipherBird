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
            checksum: "17850177c0d5d88059ebc9ac6268d13208165908fabdb1aae7cc5a5bdc1710ea"
        ),
    ]
)
