import Foundation

// MARK: - Runtime Supervisor Types

public struct RuntimeCommandResult: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public enum RuntimeSupervisorError: Error, LocalizedError, Sendable, Equatable {
    case runtimeUnavailable
    case launchFailed(String)
    case commandFailed(subcommand: String, exitCode: Int32, detail: String)

    public var errorDescription: String? {
        switch self {
        case .runtimeUnavailable:
            return "Lavania runtime binary was not found in the app bundle, on PATH, or via uv."
        case let .launchFailed(reason):
            return "Failed to launch the Lavania runtime process: \(reason)"
        case let .commandFailed(subcommand, exitCode, detail):
            if detail.isEmpty {
                return "Lavania '\(subcommand)' exited with status \(exitCode)."
            }
            return "Lavania '\(subcommand)' exited with status \(exitCode): \(detail)"
        }
    }
}

public enum RuntimeBinarySource: Sendable, Equatable {
    case bundled(URL)
    case pathExecutable(URL)
    case uvDev(uvURL: URL, workingDirectory: URL?)
    case unavailable

    public var isNativeRust: Bool {
        switch self {
        case let .bundled(url), let .pathExecutable(url):
            return url.lastPathComponent == RuntimeSupervisor.nativeRustBinaryName
        case .uvDev, .unavailable:
            return false
        }
    }

    public var description: String {
        switch self {
        case let .bundled(url):
            if url.lastPathComponent == RuntimeSupervisor.nativeRustBinaryName {
                return "Native Rust Runtime (lavania-rs)"
            }
            return "Bundled Runtime (\(url.lastPathComponent))"
        case let .pathExecutable(url):
            if url.lastPathComponent == RuntimeSupervisor.nativeRustBinaryName {
                return "Native Rust Runtime (\(url.path))"
            }
            return "System CLI (\(url.path))"
        case let .uvDev(_, workingDirectory):
            if let workingDirectory {
                return "Dev Runtime via uv (\(workingDirectory.lastPathComponent))"
            }
            return "Dev Runtime via uv"
        case .unavailable:
            return "Runtime Not Found"
        }
    }
}

// MARK: - Runtime Supervisor

public final class RuntimeSupervisor: Sendable {
    public static let nativeRustBinaryName = "lavania-rs"
    public static let dataDirEnvKey = "LAVANIA_DATA_DIR"

    public typealias CommandRunner = @Sendable (
        _ executableURL: URL,
        _ arguments: [String],
        _ workingDirectory: URL?,
        _ environment: [String: String]
    ) async throws -> RuntimeCommandResult

    public typealias ReachabilityChecker = @Sendable (_ baseURL: URL) async -> Bool

    public let source: RuntimeBinarySource
    public var sourceDescription: String { source.description }

    private let environment: [String: String]
    private let commandRunner: CommandRunner
    private let reachabilityChecker: ReachabilityChecker

    public init(
        bundleResourceURL: URL? = Bundle.main.resourceURL,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        workingDirectory: URL? = nil,
        commandRunner: CommandRunner? = nil,
        reachabilityChecker: ReachabilityChecker? = nil
    ) {
        self.environment = environment
        self.source = Self.resolveRuntimeSource(
            bundleResourceURL: bundleResourceURL,
            environment: environment,
            workingDirectory: workingDirectory
        )
        self.commandRunner = commandRunner ?? Self.runProcess
        self.reachabilityChecker = reachabilityChecker ?? Self.defaultReachabilityCheck
    }

    public init(
        source: RuntimeBinarySource,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        commandRunner: CommandRunner? = nil,
        reachabilityChecker: ReachabilityChecker? = nil
    ) {
        self.source = source
        self.environment = environment
        self.commandRunner = commandRunner ?? Self.runProcess
        self.reachabilityChecker = reachabilityChecker ?? Self.defaultReachabilityCheck
    }

    // MARK: - Lifecycle Operations

    @discardableResult
    public func startDaemon() async throws -> String {
        try await invoke(subcommand: "start")
    }

    @discardableResult
    public func stopDaemon() async throws -> String {
        try await invoke(subcommand: "stop")
    }

    public func checkReachability(baseURL: URL = LavaniaAPIClient.defaultBaseURL) async -> Bool {
        guard LavaniaAPIClient.isLoopbackURL(baseURL) else {
            return false
        }
        return await reachabilityChecker(baseURL)
    }

    // MARK: - Source Discovery

    public static func resolveRuntimeSource(
        bundleResourceURL: URL? = Bundle.main.resourceURL,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        workingDirectory: URL? = nil
    ) -> RuntimeBinarySource {
        let fm = FileManager.default

        if let resourceURL = bundleResourceURL {
            let runtimeDir = resourceURL.appendingPathComponent("runtime", isDirectory: true)
            let bundledCandidates = [
                runtimeDir.appendingPathComponent(nativeRustBinaryName),
                runtimeDir.appendingPathComponent("Lavania Backend"),
                runtimeDir.appendingPathComponent("lavania"),
                runtimeDir
                    .appendingPathComponent("lavania", isDirectory: true)
                    .appendingPathComponent("lavania"),
            ]
            for candidate in bundledCandidates where isExecutableFile(at: candidate, fileManager: fm) {
                return .bundled(candidate)
            }
        }

        let searchDirectories = executableSearchDirectories(environment: environment)
        if let rustURL = findExecutable(
            named: nativeRustBinaryName,
            in: searchDirectories,
            fileManager: fm
        ) {
            return .pathExecutable(rustURL)
        }
        if let lavaniaURL = findExecutable(named: "lavania", in: searchDirectories, fileManager: fm) {
            return .pathExecutable(lavaniaURL)
        }

        if let uvURL = findExecutable(named: "uv", in: searchDirectories, fileManager: fm) {
            let resolvedDir = workingDirectory ?? discoverDevProjectDirectory(fileManager: fm)
            return .uvDev(uvURL: uvURL, workingDirectory: resolvedDir)
        }

        return .unavailable
    }

    // MARK: - Private Helpers

    private func invoke(subcommand: String) async throws -> String {
        let executableURL: URL
        let arguments: [String]
        let workingDirectory: URL?

        switch source {
        case let .bundled(url):
            executableURL = url
            arguments = [subcommand]
            workingDirectory = nil
        case let .pathExecutable(url):
            executableURL = url
            arguments = [subcommand]
            workingDirectory = nil
        case let .uvDev(uvURL, dir):
            executableURL = uvURL
            arguments = ["run", "lavania", subcommand]
            workingDirectory = dir
        case .unavailable:
            throw RuntimeSupervisorError.runtimeUnavailable
        }

        var childEnvironment = environment
        if executableURL.lastPathComponent == Self.nativeRustBinaryName,
           let rootOverride = childEnvironment[LavaniaAPIClient.rootEnvKey]?
               .trimmingCharacters(in: .whitespacesAndNewlines),
           !rootOverride.isEmpty,
           (childEnvironment[Self.dataDirEnvKey]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        {
            childEnvironment[Self.dataDirEnvKey] = (rootOverride as NSString).expandingTildeInPath
        }

        let result = try await commandRunner(executableURL, arguments, workingDirectory, childEnvironment)
        guard result.exitCode == 0 else {
            let combined = [result.stderr, result.stdout]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty } ?? ""
            throw RuntimeSupervisorError.commandFailed(
                subcommand: subcommand,
                exitCode: result.exitCode,
                detail: String(combined.prefix(300))
            )
        }

        let output = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if !output.isEmpty {
            return output
        }
        return subcommand == "start"
            ? "Lavania daemon started."
            : "Lavania daemon stopped."
    }

    private static func executableSearchDirectories(environment: [String: String]) -> [URL] {
        var paths: [String] = []
        if let rawPath = environment["PATH"], !rawPath.isEmpty {
            paths.append(contentsOf: rawPath.split(separator: ":").map(String.init))
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let fallbackDirs = [
            "\(home)/.local/bin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
        ]
        for dir in fallbackDirs where !paths.contains(dir) {
            paths.append(dir)
        }
        return paths.map { URL(fileURLWithPath: $0, isDirectory: true) }
    }

    private static func findExecutable(
        named name: String,
        in directories: [URL],
        fileManager: FileManager
    ) -> URL? {
        for directory in directories {
            let candidate = directory.appendingPathComponent(name)
            if isExecutableFile(at: candidate, fileManager: fileManager) {
                return candidate
            }
        }
        return nil
    }

    private static func isExecutableFile(at url: URL, fileManager: FileManager) -> Bool {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue
        else {
            return false
        }
        return fileManager.isExecutableFile(atPath: url.path)
    }

    private static func discoverDevProjectDirectory(fileManager: FileManager) -> URL? {
        var current = URL(fileURLWithPath: fileManager.currentDirectoryPath, isDirectory: true)
        for _ in 0 ..< 6 {
            let pyproject = current.appendingPathComponent("pyproject.toml")
            if fileManager.fileExists(atPath: pyproject.path) {
                return current
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path {
                break
            }
            current = parent
        }
        return nil
    }

    private static func runProcess(
        executableURL: URL,
        arguments: [String],
        workingDirectory: URL?,
        environment: [String: String]
    ) async throws -> RuntimeCommandResult {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = executableURL
                process.arguments = arguments
                if let workingDirectory {
                    process.currentDirectoryURL = workingDirectory
                }
                process.environment = environment

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(
                        throwing: RuntimeSupervisorError.launchFailed(error.localizedDescription)
                    )
                    return
                }

                let group = DispatchGroup()
                let collector = OutputCollector()

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    collector.setStdout(data)
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    let data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    collector.setStderr(data)
                    group.leave()
                }

                process.waitUntilExit()
                group.wait()

                let (stdoutData, stderrData) = collector.snapshot()
                let stdout = String(data: stdoutData, encoding: .utf8) ?? ""
                let stderr = String(data: stderrData, encoding: .utf8) ?? ""
                continuation.resume(
                    returning: RuntimeCommandResult(
                        exitCode: process.terminationStatus,
                        stdout: stdout,
                        stderr: stderr
                    )
                )
            }
        }
    }

    private static func defaultReachabilityCheck(baseURL: URL) async -> Bool {
        guard LavaniaAPIClient.isLoopbackURL(baseURL),
              let healthURL = URL(string: "/health", relativeTo: baseURL)?.absoluteURL,
              LavaniaAPIClient.isLoopbackURL(healthURL)
        else {
            return false
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 2.0
        config.timeoutIntervalForResource = 3.0
        config.httpShouldSetCookies = false
        config.urlCache = nil
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: healthURL)
        request.httpMethod = "GET"
        do {
            let (_, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return false
            }
            return (200 ... 299).contains(http.statusCode)
        } catch {
            return false
        }
    }
}

private final class OutputCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var stdoutData = Data()
    private var stderrData = Data()

    func setStdout(_ data: Data) {
        lock.lock()
        stdoutData = data
        lock.unlock()
    }

    func setStderr(_ data: Data) {
        lock.lock()
        stderrData = data
        lock.unlock()
    }

    func snapshot() -> (Data, Data) {
        lock.lock()
        defer { lock.unlock() }
        return (stdoutData, stderrData)
    }
}
