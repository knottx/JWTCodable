// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "JWTCodable",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .tvOS(.v15),
        .watchOS(.v8),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "JWTCodable", targets: ["JWTCodable"]),
    ],
    targets: [
        .target(name: "JWTCodable"),
        .testTarget(name: "JWTCodableTests", dependencies: ["JWTCodable"]),
    ],
    swiftLanguageModes: [.v6]
)
