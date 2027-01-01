// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Ap2p",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .library(name: "Ap2p", targets: ["Ap2p"]),
    ],
    targets: [
        .binaryTarget(
            name: "ap2p_ffiFFI",
            path: "Artifacts/ap2p_ffi.xcframework"
        ),
        .target(
            name: "Ap2pFfi",
            dependencies: ["ap2p_ffiFFI"],
            swiftSettings: [
                .swiftLanguageMode(.v5),
            ]
        ),
        .target(
            name: "Ap2p",
            dependencies: ["Ap2pFfi"]
        ),
        .executableTarget(
            name: "InteropPeer",
            dependencies: ["Ap2p"]
        ),
        .testTarget(
            name: "Ap2pTests",
            dependencies: ["Ap2p"]
        ),
    ]
)
