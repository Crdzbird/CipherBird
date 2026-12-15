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
            checksum: "464b20cd0020ec2d174a998d52c740d3236e71c74ef07553441cf26e54994b7a"
        ),
    ]
)
