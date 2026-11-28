// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "CipherBirdSliceTests",
    platforms: [
        .iOS(.v15),
        .macOS(.v14),
        .watchOS(.v10),
    ],
    dependencies: [
        .package(name: "CipherBird", path: ".."),
    ],
    targets: [
        .testTarget(
            name: "CipherBirdSliceTests",
            dependencies: [.product(name: "CipherBirdC", package: "CipherBird")],
            path: "Tests/CipherBirdSliceTests",
            resources: [.copy("Fixtures")]
        ),
    ]
)
