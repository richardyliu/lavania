import Foundation
import Observation

@MainActor
@Observable
public final class AppState {
    // MARK: - Observable State

    public var selectedSection: DesktopSection = .overview
    public var overview: DesktopOverview?
    public var mcpClients: MCPClientsPayload?
    public var privacyTestResult: PrivacyTestPayload?
    public var lastEdgePull: EdgePullPayload?
    public var isLoading: Bool = false
    public var isBusyAction: Bool = false
    public var daemonReachable: Bool = false
    public var errorBanner: String?
    public var infoBanner: String?
    public private(set) var baseURL: URL
    public var lastRefreshedAt: Date?
    public var runtimeSourceDescription: String

    // MARK: - Wave 1 Productivity State

    public var askHistory: [AskChatTurn] = []
    public var isAsking: Bool = false
    public var currentBrief: BriefPayload?
    public var autoListItems: [AutoListItem] = []
    public var playbooks: [PlaybookItem] = []
    public var dataSources: DataSourcesPayload?

    // MARK: - Wave 2 Sovereignty State

    public var accessPolicies: [AgentAccessPolicy] = []
    public var pendingKnocks: [KnockRequest] = []
    public var recentKnocks: [KnockRequest] = []
    public var accessAudit: [AccessAuditEntry] = []
    public var lastIssuedToken: AgentTokenIssuePayload?
    public var lastVaultVerify: VaultVerifyResult?
    public var lastVaultExport: VaultExportResult?
    public var lastFolderExport: ReadableFolderExportResult?

    // MARK: - Dependencies

    @ObservationIgnored
    private let client: any LavaniaAPIClientProtocol

    @ObservationIgnored
    private let supervisor: RuntimeSupervisor

    @ObservationIgnored
    private let pollingHandle = PollingHandle()

    @ObservationIgnored
    private var activeRefreshCount: Int = 0

    // MARK: - Initializers

    public init(
        client: any LavaniaAPIClientProtocol,
        supervisor: RuntimeSupervisor = RuntimeSupervisor(),
        baseURL: URL = LavaniaAPIClient.defaultBaseURL
    ) {
        self.client = client
        self.supervisor = supervisor
        self.baseURL = baseURL
        self.runtimeSourceDescription = supervisor.sourceDescription
    }

    public convenience init() {
        let baseURL = LavaniaAPIClient.defaultBaseURL
        let client = LavaniaAPIClient(baseURL: baseURL)
        let supervisor = RuntimeSupervisor()
        self.init(client: client, supervisor: supervisor, baseURL: baseURL)
    }

    deinit {
        pollingHandle.cancel()
    }

    // MARK: - Polling Lifecycle

    public func startPolling(intervalSeconds: TimeInterval = 3.0) {
        stopPolling()
        let clampedInterval = max(0.2, intervalSeconds)
        let nanoseconds = UInt64(clampedInterval * 1_000_000_000)

        let task = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: nanoseconds)
                } catch {
                    break
                }
                guard !Task.isCancelled, let self else {
                    break
                }
                await self.refreshAll()
            }
        }
        pollingHandle.replace(with: task)
    }

    public func stopPolling() {
        pollingHandle.cancel()
    }

    // MARK: - Refresh

    public func refreshAll() async {
        activeRefreshCount += 1
        isLoading = true
        defer {
            activeRefreshCount = max(0, activeRefreshCount - 1)
            isLoading = activeRefreshCount > 0
        }

        do {
            let fetchedOverview = try await client.fetchOverview()
            overview = fetchedOverview
            daemonReachable = true
            lastRefreshedAt = Date()

            do {
                mcpClients = try await client.fetchMCPClients()
                errorBanner = nil
            } catch {
                // Keep overview healthy even if optional MCP detection failed.
                errorBanner = error.localizedDescription
            }

            await refreshKnocksSilently()
        } catch {
            daemonReachable = false
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Control Actions

    public func toggleCapturePause() async {
        let currentlyPaused = overview?.capturePaused ?? false
        await performAction { [self] in
            let result: CaptureTogglePayload
            if currentlyPaused {
                result = try await client.resumeCapture()
            } else {
                result = try await client.pauseCapture()
            }
            infoBanner = result.capturePaused
                ? "Live capture paused."
                : "Live capture resumed."
            await refreshOverviewSilently()
        }
    }

    public func setLocalOCREnabled(_ enabled: Bool) async {
        await performAction { [self] in
            let updated = try await client.toggleLocalOCR(enabled: enabled)
            if enabled {
                infoBanner = updated.ocrReady
                    ? "Local on-device OCR enabled and ready (\(updated.ocrBackend))."
                    : "Local on-device OCR enabled in settings (\(updated.ocrDetail.isEmpty ? updated.ocrState : updated.ocrDetail))."
            } else {
                infoBanner = "Local on-device OCR disabled."
            }
            await refreshOverviewSilently()
        }
    }

    public func setHardwareTier(_ tier: String) async {
        await performAction { [self] in
            let updated = try await client.setHardwareTier(tier)
            infoBanner = "Hardware tier updated to \(updated.tierLabel) (override: \(updated.tierOverride))."
            await refreshOverviewSilently()
        }
    }

    public func startEdgeSidecar() async {
        await performAction { [self] in
            let status = try await client.startEdge()
            if status.running {
                infoBanner = "Edge sidecar started (\(status.backend) · \(status.modelId))."
            } else {
                infoBanner = "Edge sidecar start requested (\(status.backend))."
            }
            await refreshOverviewSilently()
        }
    }

    public func stopEdgeSidecar() async {
        await performAction { [self] in
            _ = try await client.stopEdge()
            infoBanner = "Edge sidecar stopped."
            await refreshOverviewSilently()
        }
    }

    public func pullEdgeWeights(dryRun: Bool, tier: String? = nil) async {
        await performAction { [self] in
            let result = try await client.pullEdge(dryRun: dryRun, tier: tier, modelId: nil)
            lastEdgePull = result
            infoBanner = result.message
            if !dryRun {
                await refreshOverviewSilently()
            }
        }
    }

    public func runPrivacyTest(text: String) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorBanner = "Enter sample text before running the Privacy Firewall sandbox."
            return
        }
        await performAction { [self] in
            let result = try await client.testPrivacy(text: text)
            privacyTestResult = result
            infoBanner = "Privacy firewall dry-run completed using an isolated ephemeral vault."
        }
    }

    public func purgeVault() async {
        await performAction { [self] in
            let result = try await client.purgeVault(confirm: true)
            infoBanner = result.message
            await refreshOverviewSilently()
        }
    }

    public func installMCPClient(_ clientId: String) async {
        await performAction { [self] in
            let result = try await client.installMCPClient(clientId)
            if result.installed {
                infoBanner = result.message
            } else {
                errorBanner = result.message
            }
            if let refreshedClients = try? await client.fetchMCPClients() {
                mcpClients = refreshedClients
            }
        }
    }

    public func triggerModelBuild() async {
        await performAction { [self] in
            let result = try await client.triggerModelBuild()
            infoBanner = result.message
            await refreshOverviewSilently()
        }
    }

    public func startLocalDaemon() async {
        await performAction { [self] in
            let message = try await supervisor.startDaemon()
            infoBanner = message
            await refreshAll()
        }
    }

    public func stopLocalDaemon() async {
        await performAction { [self] in
            let message = try await supervisor.stopDaemon()
            daemonReachable = false
            overview = nil
            infoBanner = message
        }
    }

    public func fetchConstellationBootstrapURL() async throws -> URL {
        try await client.createConstellationBootstrapURL()
    }

    public func dismissBanners() {
        errorBanner = nil
        infoBanner = nil
    }

    // MARK: - Wave 1 Pillar 1: Ask Lavania Actions

    public func sendAskQuestion(_ question: String, days: Int? = nil) async {
        let trimmed = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorBanner = "Enter a question to ask Lavania."
            return
        }

        let turnId = UUID().uuidString
        let askedAt = Date()
        askHistory.append(
            AskChatTurn(
                id: turnId,
                question: trimmed,
                response: nil,
                errorMessage: nil,
                askedAt: askedAt
            )
        )
        isAsking = true
        errorBanner = nil
        defer { isAsking = false }

        do {
            let response = try await client.askLavania(
                question: trimmed,
                days: days,
                sources: nil,
                includeChains: true
            )
            replaceAskTurn(
                AskChatTurn(
                    id: turnId,
                    question: trimmed,
                    response: response,
                    errorMessage: nil,
                    askedAt: askedAt
                )
            )
        } catch {
            let message = error.localizedDescription
            replaceAskTurn(
                AskChatTurn(
                    id: turnId,
                    question: trimmed,
                    response: nil,
                    errorMessage: message,
                    askedAt: askedAt
                )
            )
            errorBanner = message
        }
    }

    public func clearAskHistory() {
        askHistory = []
    }

    // MARK: - Wave 1 Pillar 2: Daily Brief & Auto-List Actions

    public func loadBrief(periodKind: String = "daily", periodKey: String? = nil) async {
        errorBanner = nil
        do {
            currentBrief = try await client.fetchBrief(
                periodKind: periodKind,
                periodKey: periodKey
            )
        } catch let error as LavaniaAPIError {
            if case let .httpError(statusCode, _) = error, statusCode == 404 {
                currentBrief = nil
                return
            }
            errorBanner = error.localizedDescription
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func generateBrief(periodKind: String = "daily", periodKey: String? = nil) async {
        await performAction { [self] in
            let generated = try await client.generateBrief(
                periodKind: periodKind,
                periodKey: periodKey
            )
            currentBrief = generated
            infoBanner = "Generated \(generated.periodKind) brief for \(generated.periodKey)."
        }
    }

    public func loadAutoList(status: String? = nil) async {
        errorBanner = nil
        do {
            let payload = try await client.fetchAutoList(status: status)
            autoListItems = payload.items
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func refreshAutoList() async {
        await performAction { [self] in
            let result = try await client.refreshAutoList(days: 3)
            autoListItems = result.items
            infoBanner = "Auto-List refreshed (\(result.added) added, \(result.totalOpen) open)."
        }
    }

    public func updateAutoListStatus(itemId: String, status: String) async {
        await performAction { [self] in
            let updated = try await client.updateAutoListItem(id: itemId, status: status)
            if let index = autoListItems.firstIndex(where: { $0.id == updated.id }) {
                autoListItems[index] = updated
            } else {
                autoListItems.append(updated)
            }
            infoBanner = "Updated task '\(updated.title)' to \(updated.status)."
        }
    }

    // MARK: - Wave 1 Pillar 3: Playbook Hub Actions

    public func loadPlaybooks() async {
        errorBanner = nil
        do {
            let payload = try await client.fetchPlaybooks(sourceKind: nil)
            playbooks = payload.playbooks
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func togglePlaybook(id: String, enabled: Bool) async {
        await performAction { [self] in
            let updated = try await client.togglePlaybook(id: id, enabled: enabled)
            upsertPlaybook(updated)
            infoBanner = updated.enabled
                ? "Enabled playbook '\(updated.title)' for connected agents."
                : "Disabled playbook '\(updated.title)' for connected agents."
        }
    }

    public func updatePlaybook(
        id: String,
        title: String,
        description: String,
        triggers: [String],
        steps: [String]
    ) async {
        await performAction { [self] in
            let updated = try await client.updatePlaybook(
                id: id,
                title: title,
                description: description,
                triggers: triggers,
                steps: steps,
                enabled: nil
            )
            upsertPlaybook(updated)
            infoBanner = "Saved playbook '\(updated.title)'."
        }
    }

    public func exportPlaybook(id: String) async -> PlaybookExportPayload? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let exported = try await client.exportPlaybook(id: id)
            infoBanner =
                "Exported shareable playbook with \(exported.redactionReport.redactedCount) personal items redacted."
            return exported
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    public func importPlaybook(jsonData: Data) async -> PlaybookImportPayload? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let imported = try await client.importPlaybook(jsonData: jsonData)
            upsertPlaybook(imported.playbook)
            infoBanner = "Imported playbook '\(imported.playbook.title)'."
            return imported
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    // MARK: - Wave 1 Pillar 4: Data Sources & Calendar Actions

    public func loadDataSources() async {
        errorBanner = nil
        do {
            dataSources = try await client.fetchDataSources()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func importSourceFolder(path: String, sourceKind: String) async {
        await performAction { [self] in
            let result = try await client.importSourceFolder(path: path, sourceKind: sourceKind)
            infoBanner = result.message
            if let refreshed = try? await client.fetchDataSources() {
                dataSources = refreshed
            }
        }
    }

    public func syncCalendar(daysBack: Int = 30, daysForward: Int = 14) async {
        await performAction { [self] in
            let result = try await client.syncCalendar(
                daysBack: daysBack,
                daysForward: daysForward
            )
            infoBanner =
                "Synced \(result.syncedCount) calendar events (\(result.totalEvents) total)."
            if let refreshed = try? await client.fetchDataSources() {
                dataSources = refreshed
            }
        }
    }

    // MARK: - Wave 2 Pillar 1: Scoped Access Control & Knock-to-Ask Actions

    public func loadAccessControl() async {
        errorBanner = nil
        do {
            let policiesPayload = try await client.fetchAccessPolicies()
            let knocksPayload = try await client.fetchKnocks()
            let auditPayload = try await client.fetchAccessAudit(limit: 50)
            accessPolicies = policiesPayload.policies
            pendingKnocks = knocksPayload.pending
            recentKnocks = knocksPayload.recent
            accessAudit = auditPayload.entries
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func refreshKnocks() async {
        do {
            let payload = try await client.fetchKnocks()
            pendingKnocks = payload.pending
            recentKnocks = payload.recent
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func saveAccessPolicy(
        agentId: String,
        displayName: String,
        allowedDomains: [String],
        allowReceipts: Bool,
        allowWrites: Bool,
        maxLookbackDays: Int?,
        knockPolicy: String,
        status: String
    ) async {
        await performAction { [self] in
            let result = try await client.upsertAccessPolicy(
                agentId: agentId,
                displayName: displayName,
                allowedDomains: allowedDomains,
                allowReceipts: allowReceipts,
                allowWrites: allowWrites,
                maxLookbackDays: maxLookbackDays,
                knockPolicy: knockPolicy,
                status: status,
                expiresAt: nil
            )
            upsertAccessPolicyItem(result.policy)
            infoBanner = "Saved access policy for \(result.policy.displayName)."
        }
    }

    public func issueScopedToken(agentId: String) async -> AgentTokenIssuePayload? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let issued = try await client.issueScopedToken(agentId: agentId)
            lastIssuedToken = issued
            upsertAccessPolicyItem(issued.policy)
            infoBanner = "Issued scoped token for \(issued.policy.displayName). Store it securely."
            return issued
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    public func revokeAccessPolicy(agentId: String) async {
        await performAction { [self] in
            let result = try await client.revokeAccessPolicy(agentId: agentId)
            upsertAccessPolicyItem(result.policy)
            if lastIssuedToken?.agentId == agentId {
                lastIssuedToken = nil
            }
            infoBanner = "Revoked access token for \(result.policy.displayName)."
        }
    }

    public func decideKnock(knockId: String, decision: String) async {
        await performAction { [self] in
            let result = try await client.decideKnock(knockId: knockId, decision: decision)
            switch result.knock.status {
            case "approved_once":
                infoBanner = "Approved one-time access for \(result.knock.agentName)."
            case "approved_domain":
                infoBanner =
                    "Approved '\(result.knock.requestedDomain)' domain access for \(result.knock.agentName)."
            case "denied":
                infoBanner = "Denied access request from \(result.knock.agentName)."
            default:
                infoBanner = "Updated knock request for \(result.knock.agentName)."
            }
            await refreshKnocksSilently()
            if let policiesPayload = try? await client.fetchAccessPolicies() {
                accessPolicies = policiesPayload.policies
            }
            if let auditPayload = try? await client.fetchAccessAudit(limit: 50) {
                accessAudit = auditPayload.entries
            }
        }
    }

    public func triggerDemoKnock(
        agentId: String = "cursor-agent",
        domain: String = "health"
    ) async {
        await performAction { [self] in
            let result = try await client.triggerDemoKnock(
                agentId: agentId,
                requestedDomain: domain
            )
            infoBanner =
                "Simulated knock from \(result.knock.agentName) requesting '\(result.knock.requestedDomain)'."
            await refreshKnocksSilently()
        }
    }

    // MARK: - Wave 2 Pillar 2: Portable Encrypted Vault & Folder Export Actions

    public func exportEncryptedVault(
        destinationPath: String,
        passphrase: String
    ) async -> VaultExportResult? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let result = try await client.exportEncryptedVault(
                destinationPath: destinationPath,
                passphrase: passphrase
            )
            lastVaultExport = result
            infoBanner = "Exported encrypted vault (\(result.fileCount) files)."
            return result
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    public func exportReadableFolder(destinationDir: String) async -> ReadableFolderExportResult? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let result = try await client.exportReadableFolder(destinationDir: destinationDir)
            lastFolderExport = result
            infoBanner = result.message
            return result
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    public func verifyEncryptedVault(
        bundlePath: String,
        passphrase: String
    ) async -> VaultVerifyResult? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let result = try await client.verifyEncryptedVault(
                bundlePath: bundlePath,
                passphrase: passphrase
            )
            lastVaultVerify = result
            infoBanner =
                "Verified encrypted vault (\(result.fileCount) files, schema v\(result.schemaVersion))."
            return result
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    public func restoreEncryptedVault(
        bundlePath: String,
        passphrase: String,
        overwrite: Bool = true
    ) async -> VaultRestoreResult? {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            let result = try await client.restoreEncryptedVault(
                bundlePath: bundlePath,
                passphrase: passphrase,
                confirm: true,
                overwrite: overwrite
            )
            infoBanner = result.message
            await refreshOverviewSilently()
            await refreshKnocksSilently()
            return result
        } catch {
            errorBanner = error.localizedDescription
            return nil
        }
    }

    // MARK: - Private Helpers

    private func replaceAskTurn(_ turn: AskChatTurn) {
        if let index = askHistory.firstIndex(where: { $0.id == turn.id }) {
            askHistory[index] = turn
        } else {
            askHistory.append(turn)
        }
    }

    private func upsertPlaybook(_ item: PlaybookItem) {
        if let index = playbooks.firstIndex(where: { $0.id == item.id }) {
            playbooks[index] = item
        } else {
            playbooks.insert(item, at: 0)
        }
    }

    private func upsertAccessPolicyItem(_ policy: AgentAccessPolicy) {
        if let index = accessPolicies.firstIndex(where: { $0.agentId == policy.agentId }) {
            accessPolicies[index] = policy
        } else {
            accessPolicies.append(policy)
        }
    }

    private func refreshKnocksSilently() async {
        if let payload = try? await client.fetchKnocks() {
            pendingKnocks = payload.pending
            recentKnocks = payload.recent
        }
    }

    private func performAction(_ operation: () async throws -> Void) async {
        isBusyAction = true
        errorBanner = nil
        defer { isBusyAction = false }

        do {
            try await operation()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    private func refreshOverviewSilently() async {
        if let updatedOverview = try? await client.fetchOverview() {
            overview = updatedOverview
            daemonReachable = true
            lastRefreshedAt = Date()
        }
    }
}

private final class PollingHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?

    func replace(with newTask: Task<Void, Never>) {
        lock.lock()
        let previous = task
        task = newTask
        lock.unlock()
        previous?.cancel()
    }

    func cancel() {
        lock.lock()
        let previous = task
        task = nil
        lock.unlock()
        previous?.cancel()
    }
}
