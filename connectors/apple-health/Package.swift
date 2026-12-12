// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "LavaniaAppleHealth",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "LavaniaAppleHealth", targets: ["LavaniaAppleHealth"]),
        .executable(name: "lavania-health-relay", targets: ["LavaniaHealthRelay"]),
    ],
    targets: [
        .target(name: "LavaniaAppleHealth"),
        .executableTarget(
            name: "LavaniaHealthRelay",
            dependencies: ["LavaniaAppleHealth"]
        ),
        .testTarget(name: "LavaniaAppleHealthTests", dependencies: ["LavaniaAppleHealth"]),
    ]
)
