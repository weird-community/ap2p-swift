// swift-tools-version: 6.0
import PackageDescription

let useLocalXCFramework = Context.environment["AP2P_USE_LOCAL_XCFRAMEWORK"] == "1"
let skipWebRTC = Context.environment["AP2P_SKIP_WEBRTC"] == "1"

var products: [Product] = [
    .library(name: "Ap2p", targets: ["Ap2p"]),
]
var dependencies: [Package.Dependency] = []

let ffiTarget: Target = useLocalXCFramework
    ? .binaryTarget(
        name: "ap2p_ffiFFI",
        path: "Artifacts/ap2p_ffi.xcframework"
    )
    : .binaryTarget(
        name: "ap2p_ffiFFI",
        url: "https://github.com/weird-community/ap2p-swift/releases/download/v0.1.0/ap2p_ffi.xcframework.zip",
        checksum: "1f31b682eee8f3d143152f0ad80b766e9294abcf4166ca55f2bd2aadc2a26cb9"
    )

var targets: [Target] = [
    ffiTarget,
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

if !skipWebRTC {
    products.append(.library(name: "Ap2pWebRTC", targets: ["Ap2pWebRTC"]))
    dependencies.append(.package(url: "https://github.com/stasel/WebRTC.git", exact: "152.0.0"))
    targets.append(
        .target(
            name: "Ap2pWebRTC",
            dependencies: [
                "Ap2p",
                .product(name: "WebRTC", package: "WebRTC"),
            ]
        )
    )
}

let package = Package(
    name: "Ap2p",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: products,
    dependencies: dependencies,
    targets: targets
)
