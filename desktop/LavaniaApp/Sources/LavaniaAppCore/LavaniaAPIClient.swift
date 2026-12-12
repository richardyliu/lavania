import Foundation

// MARK: - Errors

public enum LavaniaAPIError: Error, LocalizedError, Sendable, Equatable {
    case nonLoopbackHostRejected(String)
    case missingBearerToken(String)
    case invalidURL(String)
    case invalidResponse
    case httpError(statusCode: Int, detail: String)
    case envelopeFailure(String)
    case missingData(String)
    case decodingError(String)
    case transportError(String)

    public var errorDescription: String? {
        switch self {
        case let .nonLoopbackHostRejected(host):
            return "Blocked non-loopback host '\(host)'. Lavania Desktop only communicates with localhost."
        case let .missingBearerToken(path):
            return "Local API bearer token was not found in \(path). Start the Lavania daemon to initialize credentials."
        case let .invalidURL(value):
            return "Invalid local API URL: \(value)"
        case .invalidResponse:
            return "Received an invalid HTTP response from the local Lavania daemon."
        case let .httpError(statusCode, detail):
            if detail.isEmpty {
                return "Local Lavania daemon returned HTTP \(statusCode)."
            }
            return "Local Lavania daemon returned HTTP \(statusCode): \(detail)"
        case let .envelopeFailure(endpoint):
            return "Lavania daemon reported a failure for \(endpoint)."
        case let .missingData(endpoint):
            return "Lavania daemon returned an empty payload for \(endpoint)."
        case let .decodingError(detail):
            return "Failed to decode Lavania daemon response: \(detail)"
        case let .transportError(detail):
            return "Unable to reach the local Lavania daemon: \(detail)"
        }
    }
}

// MARK: - Protocol

public protocol LavaniaAPIClientProtocol: Sendable {
    func fetchOverview() async throws -> DesktopOverview
    func fetchHardwareProfile() async throws -> HardwareProfilePayload
    func setHardwareTier(_ tier: String) async throws -> HardwareProfilePayload
    func fetchEdgeStatus() async throws -> EdgeStatusPayload
    func startEdge() async throws -> EdgeStatusPayload
    func stopEdge() async throws -> EdgeStatusPayload
    func pullEdge(dryRun: Bool, tier: String?, modelId: String?) async throws -> EdgePullPayload
    func fetchPrivacyStatus() async throws -> PrivacyStatusPayload
    func testPrivacy(text: String) async throws -> PrivacyTestPayload
    func purgeVault(confirm: Bool) async throws -> PrivacyPurgePayload
    func pauseCapture() async throws -> CaptureTogglePayload
    func resumeCapture() async throws -> CaptureTogglePayload
    func fetchMCPClients() async throws -> MCPClientsPayload
    func installMCPClient(_ clientId: String) async throws -> MCPInstallPayload
    func triggerModelBuild() async throws -> ModelBuildPayload
    func createConstellationBootstrapURL() async throws -> URL
}

public extension LavaniaAPIClientProtocol {
    func pullEdge(
        dryRun: Bool = true,
        tier: String? = nil,
        modelId: String? = nil
    ) async throws -> EdgePullPayload {
        try await pullEdge(dryRun: dryRun, tier: tier, modelId: modelId)
    }

    func purgeVault(confirm: Bool = true) async throws -> PrivacyPurgePayload {
        try await purgeVault(confirm: confirm)
    }
}

// MARK: - Request Bodies

private struct HardwareTierRequest: Encodable, Sendable {
    let tier: String
}

private struct EdgePullRequest: Encodable, Sendable {
    let dryRun: Bool
    let tier: String?
    let modelId: String?

    enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case tier
        case modelId = "model_id"
    }
}

private struct PrivacyTestRequest: Encodable, Sendable {
    let text: String
}

private struct PrivacyPurgeRequest: Encodable, Sendable {
    let confirm: Bool
}

private struct FastAPIErrorPayload: Decodable {
    let detail: FastAPIErrorDetail?
}

private enum FastAPIErrorDetail: Decodable {
    case string(String)
    case list([FastAPIValidationIssue])

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let text = try? container.decode(String.self) {
            self = .string(text)
        } else if let issues = try? container.decode([FastAPIValidationIssue].self) {
            self = .list(issues)
        } else {
            self = .string("")
        }
    }

    var summary: String {
        switch self {
        case let .string(text):
            return text
        case let .list(issues):
            return issues.map(\.msg).filter { !$0.isEmpty }.joined(separator: "; ")
        }
    }
}

private struct FastAPIValidationIssue: Decodable {
    let msg: String
}

// MARK: - Loopback HTTP API Client

public final class LavaniaAPIClient: LavaniaAPIClientProtocol, Sendable {
    public static let defaultBaseURL = URL(string: "http://127.0.0.1:8742")!
    public static let localAPITokenEnvKey = "LAVANIA_LOCAL_API_TOKEN"
    public static let rootEnvKey = "LAVANIA_ROOT"

    public let baseURL: URL

    private let session: URLSession
    private let tokenProvider: @Sendable () -> String?
    private let envFilePathDescription: String

    public init(
        baseURL: URL = LavaniaAPIClient.defaultBaseURL,
        token: String? = nil,
        envFileURL: URL? = nil,
        session: URLSession? = nil
    ) {
        self.baseURL = baseURL
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 30
            config.timeoutIntervalForResource = 300
            config.httpShouldSetCookies = false
            config.httpCookieAcceptPolicy = .never
            config.urlCache = nil
            self.session = URLSession(configuration: config)
        }

        let resolvedEnvURL = envFileURL ?? Self.defaultEnvFileURL()
        self.envFilePathDescription = resolvedEnvURL.path

        if let token {
            let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
            self.tokenProvider = { trimmed.isEmpty ? nil : trimmed }
        } else {
            let capturedEnvURL = envFileURL
            self.tokenProvider = {
                Self.loadEnvToken(envFileURL: capturedEnvURL)
            }
        }
    }

    // MARK: - Static Helpers

    /// Strictly validates that a URL uses HTTP(S) and targets a loopback host (`127.0.0.1`, `localhost`, or `::1`).
    public static func isLoopbackURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            return false
        }
        if url.user != nil || url.password != nil {
            return false
        }
        guard let rawHost = url.host(percentEncoded: false), !rawHost.isEmpty else {
            return false
        }
        var normalized = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if normalized.hasPrefix("[") && normalized.hasSuffix("]") {
            normalized = String(normalized.dropFirst().dropLast())
        }
        return normalized == "127.0.0.1" || normalized == "localhost" || normalized == "::1"
    }

    /// Resolves the default owner env file path (`$LAVANIA_ROOT/env` or `~/.lavania/env`).
    public static func defaultEnvFileURL(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let rootOverride = environment[rootEnvKey]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rootOverride.isEmpty
        {
            let expanded = (rootOverride as NSString).expandingTildeInPath
            return URL(fileURLWithPath: expanded, isDirectory: true).appendingPathComponent("env")
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".lavania", isDirectory: true)
            .appendingPathComponent("env")
    }

    /// Parses `LAVANIA_LOCAL_API_TOKEN` from dotenv file contents, ignoring comments, quotes, and surrounding whitespace.
    public static func parseEnvToken(contents: String) -> String? {
        var matchedToken: String?
        for rawLine in contents.components(separatedBy: .newlines) {
            let trimmedLine = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedLine.isEmpty || trimmedLine.hasPrefix("#") {
                continue
            }

            var candidateLine = trimmedLine
            if candidateLine.hasPrefix("export ") {
                candidateLine = String(candidateLine.dropFirst("export ".count))
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            }

            guard let separatorIndex = candidateLine.firstIndex(of: "=") else {
                continue
            }

            let key = candidateLine[..<separatorIndex].trimmingCharacters(in: .whitespacesAndNewlines)
            guard key == localAPITokenEnvKey else {
                continue
            }

            let rawValue = candidateLine[candidateLine.index(after: separatorIndex)...]
                .trimmingCharacters(in: .whitespacesAndNewlines)

            let parsedValue: String
            if rawValue.count >= 2,
               (rawValue.hasPrefix("\"") && rawValue.hasSuffix("\""))
               || (rawValue.hasPrefix("'") && rawValue.hasSuffix("'"))
            {
                parsedValue = String(rawValue.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                // Strip optional inline comment for unquoted values.
                if let commentRange = rawValue.range(of: #"\s+#"#, options: .regularExpression) {
                    parsedValue = String(rawValue[..<commentRange.lowerBound])
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    parsedValue = rawValue
                }
            }

            if !parsedValue.isEmpty {
                matchedToken = parsedValue
            }
        }
        return matchedToken
    }

    /// Loads the owner Bearer token from an explicit env file, environment override, or `~/.lavania/env`.
    public static func loadEnvToken(
        envFileURL: URL? = nil,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String? {
        if let envFileURL {
            return readEnvTokenFile(at: envFileURL)
        }
        if let envValue = environment[localAPITokenEnvKey]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envValue.isEmpty
        {
            return envValue
        }
        return readEnvTokenFile(at: defaultEnvFileURL(environment: environment))
    }

    private static func readEnvTokenFile(at url: URL) -> String? {
        if let resourceValues = try? url.resourceValues(forKeys: [.isSymbolicLinkKey]),
           resourceValues.isSymbolicLink == true
        {
            return nil
        }
        guard let contents = try? String(contentsOf: url, encoding: .utf8) else {
            return nil
        }
        return parseEnvToken(contents: contents)
    }

    // MARK: - API Methods

    public func fetchOverview() async throws -> DesktopOverview {
        try await send(method: "GET", path: "/desktop/overview")
    }

    public func fetchHardwareProfile() async throws -> HardwareProfilePayload {
        try await send(method: "GET", path: "/hardware/profile")
    }

    public func setHardwareTier(_ tier: String) async throws -> HardwareProfilePayload {
        try await send(
            method: "POST",
            path: "/hardware/tier",
            body: HardwareTierRequest(tier: tier)
        )
    }

    public func fetchEdgeStatus() async throws -> EdgeStatusPayload {
        try await send(method: "GET", path: "/edge/status")
    }

    public func startEdge() async throws -> EdgeStatusPayload {
        try await send(method: "POST", path: "/edge/start")
    }

    public func stopEdge() async throws -> EdgeStatusPayload {
        try await send(method: "POST", path: "/edge/stop")
    }

    public func pullEdge(
        dryRun: Bool,
        tier: String?,
        modelId: String?
    ) async throws -> EdgePullPayload {
        try await send(
            method: "POST",
            path: "/edge/pull",
            body: EdgePullRequest(dryRun: dryRun, tier: tier, modelId: modelId)
        )
    }

    public func fetchPrivacyStatus() async throws -> PrivacyStatusPayload {
        try await send(method: "GET", path: "/privacy/status")
    }

    public func testPrivacy(text: String) async throws -> PrivacyTestPayload {
        try await send(
            method: "POST",
            path: "/privacy/test",
            body: PrivacyTestRequest(text: text)
        )
    }

    public func purgeVault(confirm: Bool) async throws -> PrivacyPurgePayload {
        try await send(
            method: "POST",
            path: "/privacy/purge-vault",
            body: PrivacyPurgeRequest(confirm: confirm)
        )
    }

    public func pauseCapture() async throws -> CaptureTogglePayload {
        try await send(method: "POST", path: "/capture/pause")
    }

    public func resumeCapture() async throws -> CaptureTogglePayload {
        try await send(method: "POST", path: "/capture/resume")
    }

    public func fetchMCPClients() async throws -> MCPClientsPayload {
        try await send(method: "GET", path: "/mcp/clients")
    }

    public func installMCPClient(_ clientId: String) async throws -> MCPInstallPayload {
        let trimmed = clientId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("/"),
              !trimmed.contains(".."),
              let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)
        else {
            throw LavaniaAPIError.invalidURL("Invalid MCP client identifier: \(clientId)")
        }
        return try await send(method: "POST", path: "/mcp/clients/\(encoded)/install")
    }

    public func triggerModelBuild() async throws -> ModelBuildPayload {
        try await send(method: "POST", path: "/desktop/model/build")
    }

    public func createConstellationBootstrapURL() async throws -> URL {
        let payload: BrowserBootstrapPayload = try await send(
            method: "POST",
            path: "/auth/browser-bootstrap",
            queryItems: [URLQueryItem(name: "view", value: "model")]
        )
        guard let resolved = URL(string: payload.bootstrapUrl, relativeTo: baseURL)?.absoluteURL else {
            throw LavaniaAPIError.invalidURL(payload.bootstrapUrl)
        }
        guard Self.isLoopbackURL(resolved) else {
            let rejectedHost = resolved.host(percentEncoded: false) ?? resolved.absoluteString
            throw LavaniaAPIError.nonLoopbackHostRejected(rejectedHost)
        }
        return resolved
    }

    // MARK: - Internal Transport

    private func send<Response: Codable & Sendable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = []
    ) async throws -> Response {
        try await executeRequest(method: method, path: path, queryItems: queryItems, bodyData: nil)
    }

    private func send<Body: Encodable, Response: Codable & Sendable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        body: Body
    ) async throws -> Response {
        let encoder = JSONEncoder()
        let encodedBody = try encoder.encode(body)
        return try await executeRequest(
            method: method,
            path: path,
            queryItems: queryItems,
            bodyData: encodedBody
        )
    }

    private func executeRequest<Response: Codable & Sendable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem],
        bodyData: Data?
    ) async throws -> Response {
        try validateLoopback(baseURL)

        guard let token = tokenProvider(), !token.isEmpty else {
            throw LavaniaAPIError.missingBearerToken(envFilePathDescription)
        }

        let targetURL = try buildURL(path: path, queryItems: queryItems)
        try validateLoopback(targetURL)

        var request = URLRequest(url: targetURL)
        request.httpMethod = method
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bodyData {
            request.httpBody = bodyData
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        let data: Data
        let rawResponse: URLResponse
        do {
            (data, rawResponse) = try await session.data(for: request)
        } catch {
            throw LavaniaAPIError.transportError(error.localizedDescription)
        }

        guard let httpResponse = rawResponse as? HTTPURLResponse else {
            throw LavaniaAPIError.invalidResponse
        }

        guard (200 ... 299).contains(httpResponse.statusCode) else {
            let detail = Self.extractErrorDetail(from: data)
            throw LavaniaAPIError.httpError(statusCode: httpResponse.statusCode, detail: detail)
        }

        let decoder = Self.makeDecoder()
        let envelope: ApiEnvelope<Response>
        do {
            envelope = try decoder.decode(ApiEnvelope<Response>.self, from: data)
        } catch {
            throw LavaniaAPIError.decodingError(error.localizedDescription)
        }

        guard envelope.success else {
            throw LavaniaAPIError.envelopeFailure(path)
        }
        guard let payload = envelope.data else {
            throw LavaniaAPIError.missingData(path)
        }
        return payload
    }

    private func validateLoopback(_ url: URL) throws {
        guard Self.isLoopbackURL(url) else {
            let rejectedHost = url.host(percentEncoded: false) ?? url.absoluteString
            throw LavaniaAPIError.nonLoopbackHostRejected(rejectedHost)
        }
    }

    private func buildURL(path: String, queryItems: [URLQueryItem]) throws -> URL {
        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: true) else {
            throw LavaniaAPIError.invalidURL(baseURL.absoluteString)
        }
        let normalizedPath = path.hasPrefix("/") ? path : "/\(path)"
        let existingPath = components.path
        if existingPath.isEmpty || existingPath == "/" {
            components.path = normalizedPath
        } else {
            let trimmedBase = existingPath.hasSuffix("/") ? String(existingPath.dropLast()) : existingPath
            components.path = trimmedBase + normalizedPath
        }
        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let resolved = components.url else {
            throw LavaniaAPIError.invalidURL(normalizedPath)
        }
        return resolved
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    private static func extractErrorDetail(from data: Data) -> String {
        guard !data.isEmpty else { return "" }
        if let parsed = try? JSONDecoder().decode(FastAPIErrorPayload.self, from: data),
           let detail = parsed.detail?.summary,
           !detail.isEmpty
        {
            return detail
        }
        if let text = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !text.isEmpty
        {
            return String(text.prefix(240))
        }
        return ""
    }
}
