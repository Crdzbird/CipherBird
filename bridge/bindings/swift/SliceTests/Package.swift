// swift-tools-version: 5.10
//
// Companion test package for the CipherBird Swift package one directory up.
// It runs every dependency bundled in CipherBird.xcframework once, through the
// C ABI, on the slice the test host loads. It lives apart from that package
// because its scheme would otherwise also build the macOS-only SwiftUI demo,
// which cannot compile for iOS or watchOS.
//
//     swift test
//     xcodebuild test -scheme CipherBirdSliceTests-Package \
//         -destination 'platform=iOS Simulator,name=<iPhone>'
//     xcodebuild test -scheme CipherBirdSliceTests-Package \
//         -destination 'platform=watchOS Simulator,name=<Apple Watch>'
//
// The watchOS run needs the watchOS slices in the XCFramework (see
// PUBLISHING.md, "watchOS slices").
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
            path: "Tests/CipherBirdSliceTests"
        ),
    ]
)
