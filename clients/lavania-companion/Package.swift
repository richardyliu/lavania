// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "LavaniaCompanion",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "LavaniaCompanionCore", targets: ["LavaniaCompanionCore"])
    ],
    targets: [
        .target(name: "LavaniaCompanionCore"),
        .testTarget(
            name: "LavaniaCompanionCoreTests",
            dependencies: ["LavaniaCompanionCore"]
        ),
    ]
)
