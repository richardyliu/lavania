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
    func toggleLocalOCR(enabled: Bool) async throws -> PermissionsPayload
    func fetchMCPClients() async throws -> MCPClientsPayload
    func installMCPClient(_ clientId: String) async throws -> MCPInstallPayload
    func triggerModelBuild() async throws -> ModelBuildPayload
    func createConstellationBootstrapURL() async throws -> URL

    // Wave 1 Productivity API
    func askLavania(
        question: String,
        days: Int?,
        sources: [String]?,
        includeChains: Bool
    ) async throws -> AskResponsePayload
    func fetchBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload
    func generateBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload
    func fetchAutoList(status: String?) async throws -> AutoListPayload
    func refreshAutoList(days: Int) async throws -> AutoListRefreshPayload
    func updateAutoListItem(id: String, status: String) async throws -> AutoListItem
    func fetchPlaybooks(sourceKind: String?) async throws -> PlaybooksListPayload
    func updatePlaybook(
        id: String,
        title: String?,
        description: String?,
        triggers: [String]?,
        steps: [String]?,
        enabled: Bool?
    ) async throws -> PlaybookItem
    func togglePlaybook(id: String, enabled: Bool) async throws -> PlaybookItem
    func exportPlaybook(id: String) async throws -> PlaybookExportPayload
    func importPlaybook(jsonData: Data) async throws -> PlaybookImportPayload
    func fetchDataSources() async throws -> DataSourcesPayload
    func importSourceFolder(path: String, sourceKind: String) async throws -> SourceImportPayload
    func syncCalendar(daysBack: Int, daysForward: Int) async throws -> CalendarSyncPayload

    // Wave 2 Sovereignty API
    func fetchAccessPolicies() async throws -> AgentPoliciesPayload
    func upsertAccessPolicy(
        agentId: String,
        displayName: String,
        allowedDomains: [String],
        allowReceipts: Bool,
        allowWrites: Bool,
        maxLookbackDays: Int?,
        knockPolicy: String,
        status: String,
        expiresAt: String?
    ) async throws -> AgentPolicySinglePayload
    func issueScopedToken(agentId: String) async throws -> AgentTokenIssuePayload
    func revokeAccessPolicy(agentId: String) async throws -> AgentPolicySinglePayload
    func fetchKnocks() async throws -> KnocksPayload
    func decideKnock(knockId: String, decision: String) async throws -> KnockSinglePayload
    func triggerDemoKnock(
        agentId: String,
        requestedDomain: String,
        toolName: String,
        queryPreview: String
    ) async throws -> KnockSinglePayload
    func fetchAccessAudit(limit: Int) async throws -> AccessAuditPayload
    func exportEncryptedVault(destinationPath: String, passphrase: String) async throws -> VaultExportResult
    func exportReadableFolder(destinationDir: String) async throws -> ReadableFolderExportResult
    func verifyEncryptedVault(bundlePath: String, passphrase: String) async throws -> VaultVerifyResult
    func restoreEncryptedVault(
        bundlePath: String,
        passphrase: String,
        confirm: Bool,
        overwrite: Bool
    ) async throws -> VaultRestoreResult

    // Wave 3 Polish API
    func fetchOnboardingState() async throws -> OnboardingStateDTO
    func completeOnboarding(
        skippedCloudSetup: Bool,
        firstAskCompleted: Bool
    ) async throws -> OnboardingStateDTO
    func resetOnboarding() async throws -> OnboardingStateDTO
    func installAgentCliShim() async throws -> AgentCliShimResultDTO
    func fetchPrivacyGuard() async throws -> PrivacyGuardStateDTO
    func updatePrivacyGuard(
        excludePrivateBrowsing: Bool,
        excludePasswordManagers: Bool,
        excludeBankingFinance: Bool,
        excludedApps: [String],
        excludedDomains: [String],
        maxStorageGb: Double,
        retentionDays: Int,
        autoPruneEnabled: Bool
    ) async throws -> PrivacyGuardStateDTO
    func prunePrivacyStorage(dryRun: Bool) async throws -> StoragePruneResultDTO
    func fetchEvidenceContext(
        evidenceId: String,
        windowMinutes: Int
    ) async throws -> EvidenceContextDTO
    func fetchAudioStatus() async throws -> LocalAudioStatusDTO
    func toggleAudio(enabled: Bool, engine: String?) async throws -> LocalAudioStatusDTO
    func importAudioFile(
        filePath: String?,
        title: String,
        sourceKind: String
    ) async throws -> AudioImportResultDTO
    func fetchAudioTranscripts(limit: Int) async throws -> AudioTranscriptsPayload
    func deleteAudioTranscript(id: String) async throws -> AudioTranscriptDeletePayload
}

public extension LavaniaAPIClientProtocol {
    func toggleLocalOCR(enabled: Bool) async throws -> PermissionsPayload {
        PermissionsPayload(
            accessibility: true,
            screenRecording: true,
            ocrReady: enabled,
            ocrBackend: "paddle",
            ocrState: enabled ? "ready" : "disabled",
            ocrEnabled: enabled,
            ocrRuntimeAvailable: true,
            ocrModelsAvailable: true,
            ocrDetail: enabled ? "ready" : "disabled in capture settings"
        )
    }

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

    func askLavania(
        question: String,
        days: Int? = nil,
        sources: [String]? = nil,
        includeChains: Bool = true
    ) async throws -> AskResponsePayload {
        try await askLavania(
            question: question,
            days: days,
            sources: sources,
            includeChains: includeChains
        )
    }

    func fetchBrief(
        periodKind: String = "daily",
        periodKey: String? = nil
    ) async throws -> BriefPayload {
        try await fetchBrief(periodKind: periodKind, periodKey: periodKey)
    }

    func generateBrief(
        periodKind: String = "daily",
        periodKey: String? = nil
    ) async throws -> BriefPayload {
        try await generateBrief(periodKind: periodKind, periodKey: periodKey)
    }

    func fetchAutoList(status: String? = nil) async throws -> AutoListPayload {
        try await fetchAutoList(status: status)
    }

    func refreshAutoList(days: Int = 3) async throws -> AutoListRefreshPayload {
        try await refreshAutoList(days: days)
    }

    func fetchPlaybooks(sourceKind: String? = nil) async throws -> PlaybooksListPayload {
        try await fetchPlaybooks(sourceKind: sourceKind)
    }

    func updatePlaybook(
        id: String,
        title: String? = nil,
        description: String? = nil,
        triggers: [String]? = nil,
        steps: [String]? = nil,
        enabled: Bool? = nil
    ) async throws -> PlaybookItem {
        try await updatePlaybook(
            id: id,
            title: title,
            description: description,
            triggers: triggers,
            steps: steps,
            enabled: enabled
        )
    }

    func importSourceFolder(
        path: String,
        sourceKind: String = "folder"
    ) async throws -> SourceImportPayload {
        try await importSourceFolder(path: path, sourceKind: sourceKind)
    }

    func syncCalendar(
        daysBack: Int = 30,
        daysForward: Int = 14
    ) async throws -> CalendarSyncPayload {
        try await syncCalendar(daysBack: daysBack, daysForward: daysForward)
    }

    func upsertAccessPolicy(
        agentId: String,
        displayName: String,
        allowedDomains: [String],
        allowReceipts: Bool,
        allowWrites: Bool,
        maxLookbackDays: Int?,
        knockPolicy: String,
        status: String,
        expiresAt: String? = nil
    ) async throws -> AgentPolicySinglePayload {
        try await upsertAccessPolicy(
            agentId: agentId,
            displayName: displayName,
            allowedDomains: allowedDomains,
            allowReceipts: allowReceipts,
            allowWrites: allowWrites,
            maxLookbackDays: maxLookbackDays,
            knockPolicy: knockPolicy,
            status: status,
            expiresAt: expiresAt
        )
    }

    func triggerDemoKnock(
        agentId: String = "cursor-agent",
        requestedDomain: String = "health",
        toolName: String = "search",
        queryPreview: String = "Check sleep quality and travel calendar correlation"
    ) async throws -> KnockSinglePayload {
        try await triggerDemoKnock(
            agentId: agentId,
            requestedDomain: requestedDomain,
            toolName: toolName,
            queryPreview: queryPreview
        )
    }

    func fetchAccessAudit(limit: Int = 50) async throws -> AccessAuditPayload {
        try await fetchAccessAudit(limit: limit)
    }

    func restoreEncryptedVault(
        bundlePath: String,
        passphrase: String,
        confirm: Bool = true,
        overwrite: Bool = true
    ) async throws -> VaultRestoreResult {
        try await restoreEncryptedVault(
            bundlePath: bundlePath,
            passphrase: passphrase,
            confirm: confirm,
            overwrite: overwrite
        )
    }

    func completeOnboarding(
        skippedCloudSetup: Bool = true,
        firstAskCompleted: Bool = false
    ) async throws -> OnboardingStateDTO {
        try await completeOnboarding(
            skippedCloudSetup: skippedCloudSetup,
            firstAskCompleted: firstAskCompleted
        )
    }

    func prunePrivacyStorage(dryRun: Bool = true) async throws -> StoragePruneResultDTO {
        try await prunePrivacyStorage(dryRun: dryRun)
    }

    func fetchEvidenceContext(
        evidenceId: String,
        windowMinutes: Int = 5
    ) async throws -> EvidenceContextDTO {
        try await fetchEvidenceContext(evidenceId: evidenceId, windowMinutes: windowMinutes)
    }

    func toggleAudio(enabled: Bool, engine: String? = nil) async throws -> LocalAudioStatusDTO {
        try await toggleAudio(enabled: enabled, engine: engine)
    }

    func importAudioFile(
        filePath: String? = nil,
        title: String,
        sourceKind: String = "file_import"
    ) async throws -> AudioImportResultDTO {
        try await importAudioFile(filePath: filePath, title: title, sourceKind: sourceKind)
    }

    func fetchAudioTranscripts(limit: Int = 30) async throws -> AudioTranscriptsPayload {
        try await fetchAudioTranscripts(limit: limit)
    }
}

// MARK: - Request Bodies

private struct OcrToggleRequest: Encodable, Sendable {
    let enabled: Bool
}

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

private struct AskLavaniaRequest: Encodable, Sendable {
    let question: String
    let days: Int?
    let sources: [String]?
    let includeChains: Bool

    enum CodingKeys: String, CodingKey {
        case question
        case days
        case sources
        case includeChains = "include_chains"
    }
}

private struct BriefGenerateRequest: Encodable, Sendable {
    let periodKind: String
    let periodKey: String?

    enum CodingKeys: String, CodingKey {
        case periodKind = "period_kind"
        case periodKey = "period_key"
    }
}

private struct AutoListRefreshRequest: Encodable, Sendable {
    let days: Int
}

private struct AutoListUpdateRequest: Encodable, Sendable {
    let status: String
}

private struct PlaybookUpdateRequest: Encodable, Sendable {
    let title: String?
    let description: String?
    let triggers: [String]?
    let steps: [String]?
    let enabled: Bool?
}

private struct PlaybookToggleRequest: Encodable, Sendable {
    let enabled: Bool
}

private struct SourceImportRequest: Encodable, Sendable {
    let path: String
    let sourceKind: String

    enum CodingKeys: String, CodingKey {
        case path
        case sourceKind = "source_kind"
    }
}

private struct CalendarSyncRequest: Encodable, Sendable {
    let daysBack: Int
    let daysForward: Int

    enum CodingKeys: String, CodingKey {
        case daysBack = "days_back"
        case daysForward = "days_forward"
    }
}

private struct AccessPolicyUpsertRequest: Encodable, Sendable {
    let displayName: String
    let allowedDomains: [String]
    let allowReceipts: Bool
    let allowWrites: Bool
    let maxLookbackDays: Int?
    let knockPolicy: String
    let status: String
    let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case displayName = "display_name"
        case allowedDomains = "allowed_domains"
        case allowReceipts = "allow_receipts"
        case allowWrites = "allow_writes"
        case maxLookbackDays = "max_lookback_days"
        case knockPolicy = "knock_policy"
        case status
        case expiresAt = "expires_at"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(displayName, forKey: .displayName)
        try container.encode(allowedDomains, forKey: .allowedDomains)
        try container.encode(allowReceipts, forKey: .allowReceipts)
        try container.encode(allowWrites, forKey: .allowWrites)
        if let maxLookbackDays {
            try container.encode(maxLookbackDays, forKey: .maxLookbackDays)
        } else {
            try container.encodeNil(forKey: .maxLookbackDays)
        }
        try container.encode(knockPolicy, forKey: .knockPolicy)
        try container.encode(status, forKey: .status)
        try container.encodeIfPresent(expiresAt, forKey: .expiresAt)
    }
}

private struct KnockDecideRequest: Encodable, Sendable {
    let decision: String
}

private struct DemoKnockRequest: Encodable, Sendable {
    let agentId: String
    let requestedDomain: String
    let toolName: String
    let queryPreview: String

    enum CodingKeys: String, CodingKey {
        case agentId = "agent_id"
        case requestedDomain = "requested_domain"
        case toolName = "tool_name"
        case queryPreview = "query_preview"
    }
}

private struct VaultExportRequest: Encodable, Sendable {
    let destinationPath: String
    let passphrase: String

    enum CodingKeys: String, CodingKey {
        case destinationPath = "destination_path"
        case passphrase
    }
}

private struct ReadableFolderExportRequest: Encodable, Sendable {
    let destinationDir: String

    enum CodingKeys: String, CodingKey {
        case destinationDir = "destination_dir"
    }
}

private struct VaultVerifyRequest: Encodable, Sendable {
    let bundlePath: String
    let passphrase: String

    enum CodingKeys: String, CodingKey {
        case bundlePath = "bundle_path"
        case passphrase
    }
}

private struct VaultRestoreRequest: Encodable, Sendable {
    let bundlePath: String
    let passphrase: String
    let confirm: Bool
    let overwrite: Bool

    enum CodingKeys: String, CodingKey {
        case bundlePath = "bundle_path"
        case passphrase
        case confirm
        case overwrite
    }
}

private struct OnboardingCompleteRequest: Encodable, Sendable {
    let skippedCloudSetup: Bool
    let firstAskCompleted: Bool

    enum CodingKeys: String, CodingKey {
        case skippedCloudSetup = "skipped_cloud_setup"
        case firstAskCompleted = "first_ask_completed"
    }
}

private struct PrivacyGuardUpdateRequest: Encodable, Sendable {
    let excludePrivateBrowsing: Bool
    let excludePasswordManagers: Bool
    let excludeBankingFinance: Bool
    let excludedApps: [String]
    let excludedDomains: [String]
    let maxStorageGb: Double
    let retentionDays: Int
    let autoPruneEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case excludePrivateBrowsing = "exclude_private_browsing"
        case excludePasswordManagers = "exclude_password_managers"
        case excludeBankingFinance = "exclude_banking_finance"
        case excludedApps = "excluded_apps"
        case excludedDomains = "excluded_domains"
        case maxStorageGb = "max_storage_gb"
        case retentionDays = "retention_days"
        case autoPruneEnabled = "auto_prune_enabled"
    }
}

private struct StoragePruneRequest: Encodable, Sendable {
    let dryRun: Bool

    enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
    }
}

private struct AudioToggleRequest: Encodable, Sendable {
    let enabled: Bool
    let engine: String?
}

private struct AudioImportRequest: Encodable, Sendable {
    let filePath: String?
    let title: String
    let sourceKind: String

    enum CodingKeys: String, CodingKey {
        case filePath = "file_path"
        case title
        case sourceKind = "source_kind"
    }
}

private struct FastAPIErrorPayload: Decodable {
    let detail: FastAPIErrorDetail?
    let error: String?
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

    public func toggleLocalOCR(enabled: Bool) async throws -> PermissionsPayload {
        try await send(
            method: "POST",
            path: "/desktop/ocr/toggle",
            body: OcrToggleRequest(enabled: enabled)
        )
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

    // MARK: - Wave 1 Productivity API Methods

    public func askLavania(
        question: String,
        days: Int?,
        sources: [String]?,
        includeChains: Bool
    ) async throws -> AskResponsePayload {
        try await send(
            method: "POST",
            path: "/desktop/ask",
            body: AskLavaniaRequest(
                question: question,
                days: days,
                sources: sources,
                includeChains: includeChains
            )
        )
    }

    public func fetchBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload {
        var queryItems = [URLQueryItem(name: "period_kind", value: periodKind)]
        if let periodKey, !periodKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            queryItems.append(URLQueryItem(name: "period_key", value: periodKey))
        }
        return try await send(method: "GET", path: "/desktop/brief", queryItems: queryItems)
    }

    public func generateBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload {
        try await send(
            method: "POST",
            path: "/desktop/brief/generate",
            body: BriefGenerateRequest(periodKind: periodKind, periodKey: periodKey)
        )
    }

    public func fetchAutoList(status: String?) async throws -> AutoListPayload {
        var queryItems: [URLQueryItem] = []
        if let status, !status.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            queryItems.append(URLQueryItem(name: "status", value: status))
        }
        return try await send(method: "GET", path: "/desktop/autolist", queryItems: queryItems)
    }

    public func refreshAutoList(days: Int) async throws -> AutoListRefreshPayload {
        try await send(
            method: "POST",
            path: "/desktop/autolist/refresh",
            body: AutoListRefreshRequest(days: days)
        )
    }

    public func updateAutoListItem(id: String, status: String) async throws -> AutoListItem {
        let encoded = try encodePathSegment(id, label: "auto-list item")
        return try await send(
            method: "PATCH",
            path: "/desktop/autolist/\(encoded)",
            body: AutoListUpdateRequest(status: status)
        )
    }

    public func fetchPlaybooks(sourceKind: String?) async throws -> PlaybooksListPayload {
        var queryItems: [URLQueryItem] = []
        if let sourceKind, !sourceKind.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            queryItems.append(URLQueryItem(name: "source_kind", value: sourceKind))
        }
        return try await send(method: "GET", path: "/desktop/playbooks", queryItems: queryItems)
    }

    public func updatePlaybook(
        id: String,
        title: String?,
        description: String?,
        triggers: [String]?,
        steps: [String]?,
        enabled: Bool?
    ) async throws -> PlaybookItem {
        let encoded = try encodePathSegment(id, label: "playbook")
        return try await send(
            method: "PUT",
            path: "/desktop/playbooks/\(encoded)",
            body: PlaybookUpdateRequest(
                title: title,
                description: description,
                triggers: triggers,
                steps: steps,
                enabled: enabled
            )
        )
    }

    public func togglePlaybook(id: String, enabled: Bool) async throws -> PlaybookItem {
        let encoded = try encodePathSegment(id, label: "playbook")
        return try await send(
            method: "POST",
            path: "/desktop/playbooks/\(encoded)/toggle",
            body: PlaybookToggleRequest(enabled: enabled)
        )
    }

    public func exportPlaybook(id: String) async throws -> PlaybookExportPayload {
        let encoded = try encodePathSegment(id, label: "playbook")
        return try await send(method: "POST", path: "/desktop/playbooks/\(encoded)/export")
    }

    public func importPlaybook(jsonData: Data) async throws -> PlaybookImportPayload {
        try await executeRequest(
            method: "POST",
            path: "/desktop/playbooks/import",
            queryItems: [],
            bodyData: jsonData
        )
    }

    public func fetchDataSources() async throws -> DataSourcesPayload {
        try await send(method: "GET", path: "/desktop/sources")
    }

    public func importSourceFolder(path: String, sourceKind: String) async throws -> SourceImportPayload {
        try await send(
            method: "POST",
            path: "/desktop/sources/import",
            body: SourceImportRequest(path: path, sourceKind: sourceKind)
        )
    }

    public func syncCalendar(daysBack: Int, daysForward: Int) async throws -> CalendarSyncPayload {
        try await send(
            method: "POST",
            path: "/desktop/sources/calendar/sync",
            body: CalendarSyncRequest(daysBack: daysBack, daysForward: daysForward)
        )
    }

    // MARK: - Wave 2 Sovereignty API Methods

    public func fetchAccessPolicies() async throws -> AgentPoliciesPayload {
        try await send(method: "GET", path: "/desktop/access/policies")
    }

    public func upsertAccessPolicy(
        agentId: String,
        displayName: String,
        allowedDomains: [String],
        allowReceipts: Bool,
        allowWrites: Bool,
        maxLookbackDays: Int?,
        knockPolicy: String,
        status: String,
        expiresAt: String?
    ) async throws -> AgentPolicySinglePayload {
        let encoded = try encodePathSegment(agentId, label: "agent")
        return try await send(
            method: "PUT",
            path: "/desktop/access/policies/\(encoded)",
            body: AccessPolicyUpsertRequest(
                displayName: displayName,
                allowedDomains: allowedDomains,
                allowReceipts: allowReceipts,
                allowWrites: allowWrites,
                maxLookbackDays: maxLookbackDays,
                knockPolicy: knockPolicy,
                status: status,
                expiresAt: expiresAt
            )
        )
    }

    public func issueScopedToken(agentId: String) async throws -> AgentTokenIssuePayload {
        let encoded = try encodePathSegment(agentId, label: "agent")
        return try await send(method: "POST", path: "/desktop/access/policies/\(encoded)/token")
    }

    public func revokeAccessPolicy(agentId: String) async throws -> AgentPolicySinglePayload {
        let encoded = try encodePathSegment(agentId, label: "agent")
        return try await send(method: "POST", path: "/desktop/access/policies/\(encoded)/revoke")
    }

    public func fetchKnocks() async throws -> KnocksPayload {
        try await send(method: "GET", path: "/desktop/access/knocks")
    }

    public func decideKnock(knockId: String, decision: String) async throws -> KnockSinglePayload {
        let encoded = try encodePathSegment(knockId, label: "knock")
        return try await send(
            method: "POST",
            path: "/desktop/access/knocks/\(encoded)/decide",
            body: KnockDecideRequest(decision: decision)
        )
    }

    public func triggerDemoKnock(
        agentId: String,
        requestedDomain: String,
        toolName: String,
        queryPreview: String
    ) async throws -> KnockSinglePayload {
        try await send(
            method: "POST",
            path: "/desktop/access/knocks/demo",
            body: DemoKnockRequest(
                agentId: agentId,
                requestedDomain: requestedDomain,
                toolName: toolName,
                queryPreview: queryPreview
            )
        )
    }

    public func fetchAccessAudit(limit: Int) async throws -> AccessAuditPayload {
        try await send(
            method: "GET",
            path: "/desktop/access/audit",
            queryItems: [URLQueryItem(name: "limit", value: String(limit))]
        )
    }

    public func exportEncryptedVault(
        destinationPath: String,
        passphrase: String
    ) async throws -> VaultExportResult {
        try await send(
            method: "POST",
            path: "/desktop/portability/export-vault",
            body: VaultExportRequest(destinationPath: destinationPath, passphrase: passphrase)
        )
    }

    public func exportReadableFolder(destinationDir: String) async throws -> ReadableFolderExportResult {
        try await send(
            method: "POST",
            path: "/desktop/portability/export-folder",
            body: ReadableFolderExportRequest(destinationDir: destinationDir)
        )
    }

    public func verifyEncryptedVault(
        bundlePath: String,
        passphrase: String
    ) async throws -> VaultVerifyResult {
        try await send(
            method: "POST",
            path: "/desktop/portability/verify-vault",
            body: VaultVerifyRequest(bundlePath: bundlePath, passphrase: passphrase)
        )
    }

    public func restoreEncryptedVault(
        bundlePath: String,
        passphrase: String,
        confirm: Bool,
        overwrite: Bool
    ) async throws -> VaultRestoreResult {
        try await send(
            method: "POST",
            path: "/desktop/portability/restore-vault",
            body: VaultRestoreRequest(
                bundlePath: bundlePath,
                passphrase: passphrase,
                confirm: confirm,
                overwrite: overwrite
            )
        )
    }

    // MARK: - Wave 3 Polish API Methods

    public func fetchOnboardingState() async throws -> OnboardingStateDTO {
        try await send(method: "GET", path: "/desktop/onboarding/state")
    }

    public func completeOnboarding(
        skippedCloudSetup: Bool,
        firstAskCompleted: Bool
    ) async throws -> OnboardingStateDTO {
        try await send(
            method: "POST",
            path: "/desktop/onboarding/complete",
            body: OnboardingCompleteRequest(
                skippedCloudSetup: skippedCloudSetup,
                firstAskCompleted: firstAskCompleted
            )
        )
    }

    public func resetOnboarding() async throws -> OnboardingStateDTO {
        try await send(method: "POST", path: "/desktop/onboarding/reset")
    }

    public func installAgentCliShim() async throws -> AgentCliShimResultDTO {
        try await send(method: "POST", path: "/desktop/agent-cli/install-shim")
    }

    public func fetchPrivacyGuard() async throws -> PrivacyGuardStateDTO {
        try await send(method: "GET", path: "/desktop/privacy-guard")
    }

    public func updatePrivacyGuard(
        excludePrivateBrowsing: Bool,
        excludePasswordManagers: Bool,
        excludeBankingFinance: Bool,
        excludedApps: [String],
        excludedDomains: [String],
        maxStorageGb: Double,
        retentionDays: Int,
        autoPruneEnabled: Bool
    ) async throws -> PrivacyGuardStateDTO {
        try await send(
            method: "PUT",
            path: "/desktop/privacy-guard",
            body: PrivacyGuardUpdateRequest(
                excludePrivateBrowsing: excludePrivateBrowsing,
                excludePasswordManagers: excludePasswordManagers,
                excludeBankingFinance: excludeBankingFinance,
                excludedApps: excludedApps,
                excludedDomains: excludedDomains,
                maxStorageGb: maxStorageGb,
                retentionDays: retentionDays,
                autoPruneEnabled: autoPruneEnabled
            )
        )
    }

    public func prunePrivacyStorage(dryRun: Bool) async throws -> StoragePruneResultDTO {
        try await send(
            method: "POST",
            path: "/desktop/privacy-guard/prune",
            body: StoragePruneRequest(dryRun: dryRun)
        )
    }

    public func fetchEvidenceContext(
        evidenceId: String,
        windowMinutes: Int
    ) async throws -> EvidenceContextDTO {
        let encoded = try encodeEvidenceId(evidenceId)
        return try await send(
            method: "GET",
            path: "/desktop/evidence/\(encoded)",
            queryItems: [URLQueryItem(name: "window_minutes", value: String(windowMinutes))]
        )
    }

    public func fetchAudioStatus() async throws -> LocalAudioStatusDTO {
        try await send(method: "GET", path: "/desktop/audio/status")
    }

    public func toggleAudio(enabled: Bool, engine: String?) async throws -> LocalAudioStatusDTO {
        try await send(
            method: "POST",
            path: "/desktop/audio/toggle",
            body: AudioToggleRequest(enabled: enabled, engine: engine)
        )
    }

    public func importAudioFile(
        filePath: String?,
        title: String,
        sourceKind: String
    ) async throws -> AudioImportResultDTO {
        try await send(
            method: "POST",
            path: "/desktop/audio/import",
            body: AudioImportRequest(
                filePath: filePath,
                title: title,
                sourceKind: sourceKind
            )
        )
    }

    public func fetchAudioTranscripts(limit: Int) async throws -> AudioTranscriptsPayload {
        try await send(
            method: "GET",
            path: "/desktop/audio/transcripts",
            queryItems: [URLQueryItem(name: "limit", value: String(limit))]
        )
    }

    public func deleteAudioTranscript(id: String) async throws -> AudioTranscriptDeletePayload {
        let encoded = try encodePathSegment(id, label: "audio transcript")
        return try await send(method: "DELETE", path: "/desktop/audio/transcripts/\(encoded)")
    }

    private func encodeEvidenceId(_ identifier: String) throws -> String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.hasPrefix("/"),
              !trimmed.contains("\\"),
              !trimmed.contains("..")
        else {
            throw LavaniaAPIError.invalidURL("Invalid evidence identifier: \(identifier)")
        }
        return trimmed
    }

    private func encodePathSegment(_ identifier: String, label: String) throws -> String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("/"),
              !trimmed.contains("\\"),
              !trimmed.contains(".."),
              let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)
        else {
            throw LavaniaAPIError.invalidURL("Invalid \(label) identifier: \(identifier)")
        }
        return encoded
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
        if let parsed = try? JSONDecoder().decode(FastAPIErrorPayload.self, from: data) {
            if let detail = parsed.detail?.summary, !detail.isEmpty {
                return detail
            }
            if let errorText = parsed.error?.trimmingCharacters(in: .whitespacesAndNewlines),
               !errorText.isEmpty
            {
                return errorText
            }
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
