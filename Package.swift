// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ApiClay",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(name: "ApiClay", targets: ["ApiClay"]),
    ],
    targets: [
        .target(name: "ApiClay", path: "Sources/ApiClay"),
        .testTarget(name: "ApiClayTests", dependencies: ["ApiClay"], path: "Tests/ApiClayTests"),
    ]
)
