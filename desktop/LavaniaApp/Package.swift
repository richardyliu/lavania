// swift-tools-version: 6.0

import Foundation
import PackageDescription

let cltFrameworksPath = "/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
let cltTestingFrameworkPath = "\(cltFrameworksPath)/Testing.framework"

let activeDeveloperDir: String? = {
    if let envDir = ProcessInfo.processInfo.environment["DEVELOPER_DIR"], !envDir.isEmpty {
        return envDir
    }
    if let symlinkTarget = try? FileManager.default.destinationOfSymbolicLink(
        atPath: "/var/db/xcode_select_link"
    ) {
        return symlinkTarget
    }
    return nil
}()

let isUsingCommandLineToolsOnly: Bool = {
    if let activeDeveloperDir {
        return activeDeveloperDir.contains("CommandLineTools")
    }
    return FileManager.default.fileExists(atPath: cltTestingFrameworkPath)
}()

let useCLTTestingWorkaround = isUsingCommandLineToolsOnly
    && FileManager.default.fileExists(atPath: cltTestingFrameworkPath)

let testSwiftSettings: [SwiftSetting] = useCLTTestingWorkaround
    ? [
        .unsafeFlags([
            "-F", cltFrameworksPath,
            "-Xfrontend", "-disable-cross-import-overlays",
        ]),
    ]
    : []

let testLinkerSettings: [LinkerSetting] = useCLTTestingWorkaround
    ? [
        .unsafeFlags([
            "-F", cltFrameworksPath,
            "-Xlinker", "-rpath", "-Xlinker", cltFrameworksPath,
        ]),
    ]
    : []

let package = Package(
    name: "LavaniaApp",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "LavaniaAppCore",
            targets: ["LavaniaAppCore"]
        ),
        .executable(
            name: "LavaniaApp",
            targets: ["LavaniaApp"]
        ),
    ],
    targets: [
        .target(
            name: "LavaniaAppCore",
            path: "Sources/LavaniaAppCore"
        ),
        .executableTarget(
            name: "LavaniaApp",
            dependencies: ["LavaniaAppCore"],
            path: "Sources/LavaniaApp"
        ),
        .testTarget(
            name: "LavaniaAppTests",
            dependencies: ["LavaniaAppCore"],
            path: "Tests/LavaniaAppTests",
            swiftSettings: testSwiftSettings,
            linkerSettings: testLinkerSettings
        ),
    ]
)
