// swift-tools-version: 5.9
import PackageDescription

let version = "1.7.1"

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
            checksum: "070a5faa6f82c1174802970e0c4f9ff072e7aca9172acba41e177524609870d1"
        ),
    ]
)
