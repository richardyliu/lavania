import Foundation
import Testing
@testable import LavaniaAppCore

// MARK: - Test Fixtures

private enum TestFixtures {
    static func makeOverview(
        capturePaused: Bool = false,
        tier: String = "XL",
        tierOverride: String = "auto",
        edgeRunning: Bool = true
    ) -> DesktopOverview {
        DesktopOverview(
            daemonRunning: true,
            daemonPid: 9001,
            daemonVersion: "0.2.0",
            captureState: capturePaused ? "paused" : "active",
            capturePaused: capturePaused,
            hardware: HardwareProfilePayload(
                osName: "macOS",
                arch: "arm64",
                chipBrand: "Apple M4 Max",
                totalRamGb: 64.0,
                availableRamGb: 40.0,
                diskFreeGb: 400.0,
                hasMetal: true,
                hasCuda: false,
                hasNpu: true,
                onAcPower: true,
                memoryPressure: "normal",
                tier: tier,
                tierLabel: "Tier \(tier)",
                tierOverride: tierOverride,
                edgeModel: "LiquidAI/LFM2.5-1.2B-Instruct",
                edgeFastPiiModel: "LiquidAI/LFM2-350M-PII-Extract-JP",
                edgeBackend: "mlx",
                embeddingModel: "LiquidAI/LFM2-ColBERT-350M",
                tier2DefaultMode: "hybrid",
                tier2LocalModel: "LiquidAI/LFM2-8B-A1B",
                ramResidentBudgetMb: 4096,
                ramBatchPeakBudgetMb: 12288,
                heavyJobAllowed: true,
                heavyJobAction: "allow",
                heavyJobReason: "Healthy headroom"
            ),
            edge: EdgeStatusPayload(
                enabled: true,
                running: edgeRunning,
                healthy: edgeRunning,
                backend: "mlx",
                modelId: "LiquidAI/LFM2.5-1.2B-Instruct",
                loopbackUrl: "http://127.0.0.1:8743",
                pid: edgeRunning ? 9100 : nil,
                rssMb: edgeRunning ? 850.0 : nil,
                latencyMs: edgeRunning ? 12.5 : nil,
                idleEvictSeconds: 300,
                weightsDownloaded: true,
                catalog: []
            ),
            privacy: PrivacyStatusPayload(
                l0Enabled: true,
                l1Enabled: true,
                l2Enabled: true,
                failClosed: true,
                rehydrateHighSensitivity: false,
                vaultTotalEntries: 6,
                countsByCategory: ["email": 2, "person": 4],
                countsBySensitivity: ["high": 1, "medium": 5],
                keychainBackend: "macos-keychain"
            ),
            modelCounts: ModelCountsPayload(
                points: 42,
                lines: 18,
                faces: 5,
                volumes: 2,
                root: 1,
                lastBuildAt: "2026-12-12T12:00:00Z"
            ),
            humanMdPath: "/Users/tester/.lavania/HUMAN.md",
            humanMdExists: true,
            humanMdBytes: 2048,
            permissions: PermissionsPayload(
                accessibility: true,
                screenRecording: true,
                ocrReady: true,
                ocrBackend: "apple-vision"
            )
        )
    }

    static func makeMCPClients(installed: Bool = false) -> MCPClientsPayload {
        MCPClientsPayload(
            clients: [
                MCPClientItem(
                    id: "claude-code",
                    name: "Claude Code",
                    detected: true,
                    installed: installed,
                    configPath: "/Users/tester/.claude.json",
                    statusDetail: installed ? "Connected" : "Detected"
                ),
            ],
            genericConfigJson: #"{"mcpServers":{"lavania":{"url":"http://127.0.0.1:8742/mcp"}}}"#
        )
    }
}

// MARK: - Fake API Client

private final class FakeAPIClient: LavaniaAPIClientProtocol, @unchecked Sendable {
    private let lock = NSLock()

    private var _overviewResult: Result<DesktopOverview, Error> = .success(TestFixtures.makeOverview())
    private var _mcpClientsResult: Result<MCPClientsPayload, Error> = .success(TestFixtures.makeMCPClients())
    private var _overviewFetchCount = 0
    private var _pauseCalls = 0
    private var _resumeCalls = 0
    private var _lastPurgeConfirm: Bool?
    private var _lastInstalledClientId: String?
    private var _buildCalls = 0
    private var _briefResult: Result<BriefPayload, Error> = .failure(
        LavaniaAPIError.httpError(statusCode: 404, detail: "No brief generated yet for this period.")
    )
    private var _askResult: Result<AskResponsePayload, Error> = .success(
        AskResponsePayload(
            answer: "You finished the Wave 1 API router [1].",
            citations: [
                AskCitation(
                    id: "c1",
                    sourceType: "session",
                    appName: "Cursor",
                    timestamp: "2026-12-12T11:00:00Z",
                    title: "Wave 1 router",
                    quote: "Exported wave1_router",
                    isDirectEvidence: true
                ),
            ],
            crossDomainLinks: [],
            mode: "retrieval_only",
            latencyMs: 15.0
        )
    )
    private var _autoListItems: [AutoListItem] = [
        AutoListItem(
            id: "al-1",
            title: "Verify Swift tests",
            context: "Run swift test on LavaniaAppTests",
            priority: "high",
            sourceApp: "Terminal",
            receiptQuote: "swift test",
            suggestedAgentPrompt: "Run swift test --filter LavaniaAppTests",
            status: "open",
            dueHint: "Today",
            createdAt: "2026-12-12T09:00:00Z",
            updatedAt: "2026-12-12T09:00:00Z"
        ),
    ]
    private var _playbooks: [PlaybookItem] = [
        PlaybookItem(
            id: "pb-1",
            title: "Release Checklist",
            description: "Run all verification gates.",
            sourceKind: "observed",
            enabled: true,
            triggers: ["before release"],
            tools: ["pytest", "ruff"],
            steps: ["Run pytest", "Run ruff"],
            expectedOutput: "All gates pass.",
            troubleshooting: [],
            evidenceCount: 3,
            updatedAt: "2026-12-12T10:00:00Z"
        ),
    ]
    private var _dataSources = DataSourcesPayload(
        obsidianVaults: [
            ObsidianVaultInfo(name: "Notes", path: "/Users/tester/Notes", markdownFiles: 12, imported: false),
        ],
        notionDetected: true,
        notionImportCount: 2,
        totalImportedDocs: 14,
        calendarPermission: "authorized",
        calendarEventsCount: 8,
        calendarLastSyncedAt: "2026-12-12T12:00:00Z",
        healthEventsCount: 40,
        iosCompanionConnected: false,
        iosCompanionEventsCount: 0
    )

    private func withLocked<T>(_ body: () -> T) -> T {
        lock.withLock(body)
    }

    var overviewFetchCount: Int {
        withLocked { _overviewFetchCount }
    }

    var pauseCalls: Int {
        withLocked { _pauseCalls }
    }

    var resumeCalls: Int {
        withLocked { _resumeCalls }
    }

    var lastPurgeConfirm: Bool? {
        withLocked { _lastPurgeConfirm }
    }

    var lastInstalledClientId: String? {
        withLocked { _lastInstalledClientId }
    }

    var buildCalls: Int {
        withLocked { _buildCalls }
    }

    func setOverviewResult(_ result: Result<DesktopOverview, Error>) {
        withLocked { _overviewResult = result }
    }

    func setMCPClientsResult(_ result: Result<MCPClientsPayload, Error>) {
        withLocked { _mcpClientsResult = result }
    }

    func setBriefResult(_ result: Result<BriefPayload, Error>) {
        withLocked { _briefResult = result }
    }

    func setAskResult(_ result: Result<AskResponsePayload, Error>) {
        withLocked { _askResult = result }
    }

    func fetchOverview() async throws -> DesktopOverview {
        let result = withLocked {
            _overviewFetchCount += 1
            return _overviewResult
        }
        return try result.get()
    }

    func fetchHardwareProfile() async throws -> HardwareProfilePayload {
        TestFixtures.makeOverview().hardware
    }

    func setHardwareTier(_ tier: String) async throws -> HardwareProfilePayload {
        let updated = TestFixtures.makeOverview(tier: tier, tierOverride: tier)
        setOverviewResult(.success(updated))
        return updated.hardware
    }

    func fetchEdgeStatus() async throws -> EdgeStatusPayload {
        TestFixtures.makeOverview().edge
    }

    func startEdge() async throws -> EdgeStatusPayload {
        let updated = TestFixtures.makeOverview(edgeRunning: true)
        setOverviewResult(.success(updated))
        return updated.edge
    }

    func stopEdge() async throws -> EdgeStatusPayload {
        let updated = TestFixtures.makeOverview(edgeRunning: false)
        setOverviewResult(.success(updated))
        return updated.edge
    }

    func pullEdge(dryRun: Bool, tier: String?, modelId: String?) async throws -> EdgePullPayload {
        EdgePullPayload(
            dryRun: dryRun,
            tier: tier ?? "XL",
            plannedFiles: ["lfm2.5.safetensors"],
            downloadedFiles: dryRun ? [] : ["lfm2.5.safetensors"],
            verified: true,
            message: dryRun ? "Dry-run pull plan ready." : "Weights downloaded and verified."
        )
    }

    func fetchPrivacyStatus() async throws -> PrivacyStatusPayload {
        TestFixtures.makeOverview().privacy
    }

    func testPrivacy(text: String) async throws -> PrivacyTestPayload {
        PrivacyTestPayload(
            l0MaskedText: text,
            l0RedactionCount: 0,
            l0Categories: [],
            l1Spans: [
                PrivacySpanItem(
                    textPreview: "alex@example.com",
                    category: "email",
                    sensitivity: "medium",
                    start: 0,
                    end: 16
                ),
            ],
            l2PseudonymizedText: "[EMAIL_1]",
            l2TokensAssigned: ["[EMAIL_1]"],
            ephemeralVaultOnly: true
        )
    }

    func purgeVault(confirm: Bool) async throws -> PrivacyPurgePayload {
        withLocked { _lastPurgeConfirm = confirm }
        return PrivacyPurgePayload(
            purgedEntries: 6,
            keysRotated: true,
            message: "Purged 6 entries and rotated vault keys."
        )
    }

    func pauseCapture() async throws -> CaptureTogglePayload {
        withLocked { _pauseCalls += 1 }
        setOverviewResult(.success(TestFixtures.makeOverview(capturePaused: true)))
        return CaptureTogglePayload(captureState: "paused", capturePaused: true)
    }

    func resumeCapture() async throws -> CaptureTogglePayload {
        withLocked { _resumeCalls += 1 }
        setOverviewResult(.success(TestFixtures.makeOverview(capturePaused: false)))
        return CaptureTogglePayload(captureState: "active", capturePaused: false)
    }

    func fetchMCPClients() async throws -> MCPClientsPayload {
        let result = withLocked { _mcpClientsResult }
        return try result.get()
    }

    func installMCPClient(_ clientId: String) async throws -> MCPInstallPayload {
        withLocked { _lastInstalledClientId = clientId }
        setMCPClientsResult(.success(TestFixtures.makeMCPClients(installed: true)))
        return MCPInstallPayload(
            clientId: clientId,
            installed: true,
            verified: true,
            message: "Connected \(clientId).",
            configPath: "/Users/tester/.claude.json"
        )
    }

    func triggerModelBuild() async throws -> ModelBuildPayload {
        withLocked { _buildCalls += 1 }
        return ModelBuildPayload(started: true, message: "Model build started.")
    }

    func createConstellationBootstrapURL() async throws -> URL {
        URL(string: "http://127.0.0.1:8742/auth/browser-bootstrap?nonce=unit-test-nonce")!
    }

    // MARK: - Wave 1 Fake Methods

    func askLavania(
        question: String,
        days: Int?,
        sources: [String]?,
        includeChains: Bool
    ) async throws -> AskResponsePayload {
        let result = withLocked { _askResult }
        return try result.get()
    }

    func fetchBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload {
        let result = withLocked { _briefResult }
        return try result.get()
    }

    func generateBrief(periodKind: String, periodKey: String?) async throws -> BriefPayload {
        let generated = BriefPayload(
            id: "brief-\(periodKey ?? "2026-12-12")",
            periodKind: periodKind,
            periodKey: periodKey ?? "2026-12-12",
            summary: "Generated brief summary.",
            accomplishments: ["Completed Wave 1 core"],
            decisions: ["Keep loopback strict"],
            blockers: [],
            timeBreakdown: [AppTimeSlice(appName: "Cursor", minutes: 90, sharePct: 75.0)],
            citations: [],
            generatedAt: "2026-12-12T18:00:00Z",
            markdown: "# Daily Brief"
        )
        setBriefResult(.success(generated))
        return generated
    }

    func fetchAutoList(status: String?) async throws -> AutoListPayload {
        let items = withLocked { _autoListItems }
        let filtered = status == nil ? items : items.filter { $0.status == status }
        return AutoListPayload(
            items: filtered,
            openCount: filtered.filter { $0.status == "open" }.count,
            doneCount: filtered.filter { $0.status == "done" }.count
        )
    }

    func refreshAutoList(days: Int) async throws -> AutoListRefreshPayload {
        let items = withLocked { _autoListItems }
        return AutoListRefreshPayload(added: 1, totalOpen: items.count, items: items)
    }

    func updateAutoListItem(id: String, status: String) async throws -> AutoListItem {
        withLocked {
            if let index = _autoListItems.firstIndex(where: { $0.id == id }) {
                let current = _autoListItems[index]
                let updated = AutoListItem(
                    id: current.id,
                    title: current.title,
                    context: current.context,
                    priority: current.priority,
                    sourceApp: current.sourceApp,
                    receiptQuote: current.receiptQuote,
                    suggestedAgentPrompt: current.suggestedAgentPrompt,
                    status: status,
                    dueHint: current.dueHint,
                    createdAt: current.createdAt,
                    updatedAt: "2026-12-12T16:00:00Z"
                )
                _autoListItems[index] = updated
                return updated
            }
            return AutoListItem(
                id: id,
                title: "Task",
                context: "",
                priority: "medium",
                suggestedAgentPrompt: "",
                status: status,
                createdAt: "2026-12-12T09:00:00Z",
                updatedAt: "2026-12-12T16:00:00Z"
            )
        }
    }

    func fetchPlaybooks(sourceKind: String?) async throws -> PlaybooksListPayload {
        let items = withLocked { _playbooks }
        let filtered = sourceKind == nil ? items : items.filter { $0.sourceKind == sourceKind }
        return PlaybooksListPayload(playbooks: filtered, total: filtered.count)
    }

    func updatePlaybook(
        id: String,
        title: String?,
        description: String?,
        triggers: [String]?,
        steps: [String]?,
        enabled: Bool?
    ) async throws -> PlaybookItem {
        withLocked {
            let current = _playbooks.first { $0.id == id } ?? _playbooks[0]
            let updated = PlaybookItem(
                id: id,
                title: title ?? current.title,
                description: description ?? current.description,
                sourceKind: current.sourceKind,
                enabled: enabled ?? current.enabled,
                triggers: triggers ?? current.triggers,
                tools: current.tools,
                steps: steps ?? current.steps,
                expectedOutput: current.expectedOutput,
                troubleshooting: current.troubleshooting,
                evidenceCount: current.evidenceCount,
                updatedAt: "2026-12-12T16:30:00Z"
            )
            if let idx = _playbooks.firstIndex(where: { $0.id == id }) {
                _playbooks[idx] = updated
            }
            return updated
        }
    }

    func togglePlaybook(id: String, enabled: Bool) async throws -> PlaybookItem {
        try await updatePlaybook(
            id: id,
            title: nil,
            description: nil,
            triggers: nil,
            steps: nil,
            enabled: enabled
        )
    }

    func exportPlaybook(id: String) async throws -> PlaybookExportPayload {
        let doc = ShareablePlaybookDocument(
            schemaVersion: 1,
            id: id,
            title: "Release Checklist",
            description: "Run all verification gates.",
            triggers: ["before release"],
            tools: ["pytest", "ruff"],
            steps: ["Run pytest", "Run ruff"],
            expectedOutput: "All gates pass.",
            troubleshooting: [],
            exportedAt: "2026-12-12T17:00:00Z"
        )
        return PlaybookExportPayload(
            playbook: doc,
            redactionReport: RedactionReport(redactedCount: 2, categories: ["email"], safeToShare: true)
        )
    }

    func importPlaybook(jsonData: Data) async throws -> PlaybookImportPayload {
        let imported = PlaybookItem(
            id: "imported-team-playbook",
            title: "Imported Team Playbook",
            description: "Shared playbook",
            sourceKind: "imported",
            enabled: true,
            triggers: ["deploy"],
            tools: ["swift"],
            steps: ["Build"],
            expectedOutput: "Done",
            troubleshooting: [],
            evidenceCount: 0,
            updatedAt: "2026-12-12T17:05:00Z"
        )
        withLocked { _playbooks.append(imported) }
        return PlaybookImportPayload(
            playbook: imported,
            redactionReport: RedactionReport(redactedCount: 0, categories: [], safeToShare: true)
        )
    }

    func fetchDataSources() async throws -> DataSourcesPayload {
        withLocked { _dataSources }
    }

    func importSourceFolder(path: String, sourceKind: String) async throws -> SourceImportPayload {
        withLocked {
            _dataSources = DataSourcesPayload(
                obsidianVaults: [
                    ObsidianVaultInfo(name: "Notes", path: path, markdownFiles: 12, imported: true),
                ],
                notionDetected: true,
                notionImportCount: 2,
                totalImportedDocs: 26,
                calendarPermission: "authorized",
                calendarEventsCount: 8,
                calendarLastSyncedAt: "2026-12-12T12:00:00Z",
                healthEventsCount: 40,
                iosCompanionConnected: false,
                iosCompanionEventsCount: 0
            )
        }
        return SourceImportPayload(
            sourceKind: sourceKind,
            path: path,
            importedFiles: 12,
            skippedFiles: 0,
            message: "Imported 12 files from \(sourceKind)."
        )
    }

    func syncCalendar(daysBack: Int, daysForward: Int) async throws -> CalendarSyncPayload {
        withLocked {
            _dataSources = DataSourcesPayload(
                obsidianVaults: _dataSources.obsidianVaults,
                notionDetected: _dataSources.notionDetected,
                notionImportCount: _dataSources.notionImportCount,
                totalImportedDocs: _dataSources.totalImportedDocs,
                calendarPermission: "authorized",
                calendarEventsCount: 15,
                calendarLastSyncedAt: "2026-12-12T17:30:00Z",
                healthEventsCount: _dataSources.healthEventsCount,
                iosCompanionConnected: _dataSources.iosCompanionConnected,
                iosCompanionEventsCount: _dataSources.iosCompanionEventsCount
            )
        }
        return CalendarSyncPayload(
            syncedCount: 7,
            totalEvents: 15,
            permissionStatus: "authorized",
            redactedNotesCount: 1,
            syncedAt: "2026-12-12T17:30:00Z"
        )
    }
}

// MARK: - AppState Tests

@Suite("AppState Polling and Control Actions")
@MainActor
struct AppStateTests {
    private func makeSupervisor(
        exitCode: Int32 = 0,
        stdout: String = "Daemon command succeeded."
    ) -> RuntimeSupervisor {
        RuntimeSupervisor(
            source: .bundled(URL(fileURLWithPath: "/Users/tester/Lavania.app/Contents/Resources/runtime/lavania")),
            commandRunner: { _, _, _, _ in
                RuntimeCommandResult(exitCode: exitCode, stdout: stdout, stderr: "")
            },
            reachabilityChecker: { _ in true }
        )
    }

    @Test("Refreshes state and recovers cleanly after daemon offline error")
    func refreshAllPopulatesStateAndRecoversFromOfflineError() async {
        let client = FakeAPIClient()
        client.setOverviewResult(.failure(LavaniaAPIError.transportError("Connection refused")))
        let state = AppState(client: client, supervisor: makeSupervisor())

        await state.refreshAll()
        #expect(!state.daemonReachable)
        #expect(state.overview == nil)
        #expect(state.errorBanner != nil)
        #expect(!state.isLoading)

        client.setOverviewResult(.success(TestFixtures.makeOverview()))
        await state.refreshAll()
        #expect(state.daemonReachable)
        #expect(state.overview?.daemonPid == 9001)
        #expect(state.mcpClients?.clients.count == 1)
        #expect(state.errorBanner == nil)
        #expect(state.lastRefreshedAt != nil)
    }

    @Test("Executes periodic polling refreshes and stops cleanly")
    func pollingExecutesRepeatedRefreshesAndStopsCleanly() async throws {
        let client = FakeAPIClient()
        let state = AppState(client: client, supervisor: makeSupervisor())

        state.startPolling(intervalSeconds: 0.2)
        try await Task.sleep(nanoseconds: 550_000_000)
        state.stopPolling()

        let countAfterStop = client.overviewFetchCount
        #expect(countAfterStop >= 2)

        try await Task.sleep(nanoseconds: 350_000_000)
        #expect(client.overviewFetchCount == countAfterStop)
    }

    @Test("Toggles live capture between paused and active states")
    func toggleCapturePauseSwitchesBetweenPausedAndActive() async {
        let client = FakeAPIClient()
        let state = AppState(client: client, supervisor: makeSupervisor())

        await state.refreshAll()
        #expect(state.overview?.capturePaused == false)

        await state.toggleCapturePause()
        #expect(client.pauseCalls == 1)
        #expect(state.overview?.capturePaused == true)
        #expect(state.infoBanner == "Live capture paused.")

        await state.toggleCapturePause()
        #expect(client.resumeCalls == 1)
        #expect(state.overview?.capturePaused == false)
        #expect(state.infoBanner == "Live capture resumed.")
    }

    @Test("Handles hardware tier, edge sidecar, privacy sandbox, vault purge, MCP, and model build actions")
    func hardwareEdgePrivacyAndMCPActions() async throws {
        let client = FakeAPIClient()
        let state = AppState(client: client, supervisor: makeSupervisor())

        await state.setHardwareTier("L")
        #expect(state.overview?.hardware.tierOverride == "L")
        #expect(state.infoBanner?.contains("Tier L") == true)

        await state.stopEdgeSidecar()
        #expect(state.overview?.edge.running == false)

        await state.startEdgeSidecar()
        #expect(state.overview?.edge.running == true)

        await state.pullEdgeWeights(dryRun: true, tier: "XL")
        #expect(state.lastEdgePull?.dryRun == true)
        #expect(state.lastEdgePull?.plannedFiles == ["lfm2.5.safetensors"])

        await state.runPrivacyTest(text: "   ")
        #expect(state.errorBanner != nil)
        #expect(state.privacyTestResult == nil)

        await state.runPrivacyTest(text: "alex@example.com")
        #expect(state.errorBanner == nil)
        #expect(state.privacyTestResult?.l2PseudonymizedText == "[EMAIL_1]")

        await state.purgeVault()
        #expect(client.lastPurgeConfirm == true)
        #expect(state.infoBanner?.contains("Purged 6 entries") == true)

        await state.installMCPClient("claude-code")
        #expect(client.lastInstalledClientId == "claude-code")
        #expect(state.mcpClients?.clients.first?.installed == true)

        await state.triggerModelBuild()
        #expect(client.buildCalls == 1)
        #expect(state.infoBanner == "Model build started.")

        let bootstrapURL = try await state.fetchConstellationBootstrapURL()
        #expect(LavaniaAPIClient.isLoopbackURL(bootstrapURL))

        state.dismissBanners()
        #expect(state.infoBanner == nil)
        #expect(state.errorBanner == nil)
    }

    @Test("Starts and stops local daemon via RuntimeSupervisor")
    func localDaemonStartAndStopUpdateState() async {
        let client = FakeAPIClient()
        let state = AppState(client: client, supervisor: makeSupervisor(stdout: "Daemon ready."))

        await state.startLocalDaemon()
        #expect(state.daemonReachable)
        #expect(state.infoBanner == "Daemon ready.")
        #expect(state.runtimeSourceDescription == "Bundled Runtime (lavania)")

        await state.stopLocalDaemon()
        #expect(!state.daemonReachable)
        #expect(state.overview == nil)
    }

    @Test("Exposes complete English metadata for all 11 DesktopSection cases in Spec §3 order")
    func desktopSectionMetadataIsCompleteAndEnglish() {
        #expect(
            DesktopSection.allCases == [
                .ask,
                .brief,
                .playbooks,
                .constellation,
                .overview,
                .sources,
                .privacy,
                .hardware,
                .agents,
                .permissions,
                .licenses,
            ]
        )
        #expect(DesktopSection.ask.title == "Ask Lavania")
        #expect(DesktopSection.ask.systemImage == "sparkles")
        #expect(DesktopSection.brief.title == "Daily Brief")
        #expect(DesktopSection.brief.systemImage == "checklist")
        #expect(DesktopSection.playbooks.title == "Playbooks")
        #expect(DesktopSection.playbooks.systemImage == "book.pages")
        #expect(DesktopSection.sources.title == "Data Sources")
        #expect(DesktopSection.sources.systemImage == "tray.and.arrow.down")
        for section in DesktopSection.allCases {
            #expect(!section.id.isEmpty)
            #expect(!section.title.isEmpty)
            #expect(!section.systemImage.isEmpty)
        }
    }

    @Test("Handles Wave 1 Ask Lavania, Brief, Auto-List, Playbooks, and Data Sources state actions")
    func wave1ProductivityActionsUpdateAppState() async {
        let client = FakeAPIClient()
        let state = AppState(client: client, supervisor: makeSupervisor())

        // Pillar 1: Ask Lavania
        await state.sendAskQuestion("   ")
        #expect(state.errorBanner != nil)
        #expect(state.askHistory.isEmpty)

        await state.sendAskQuestion("What did I build today?", days: 7)
        #expect(!state.isAsking)
        #expect(state.errorBanner == nil)
        #expect(state.askHistory.count == 1)
        #expect(state.askHistory.first?.response?.citations.count == 1)

        state.clearAskHistory()
        #expect(state.askHistory.isEmpty)

        // Pillar 2: Daily Brief (404 clears cleanly without errorBanner) & Auto-List
        await state.loadBrief(periodKind: "daily", periodKey: "2026-12-12")
        #expect(state.currentBrief == nil)
        #expect(state.errorBanner == nil)

        await state.generateBrief(periodKind: "daily", periodKey: "2026-12-12")
        #expect(state.currentBrief?.periodKey == "2026-12-12")
        #expect(state.infoBanner?.contains("Generated daily brief") == true)

        await state.loadAutoList()
        #expect(state.autoListItems.count == 1)
        await state.refreshAutoList()
        #expect(state.infoBanner?.contains("Auto-List refreshed") == true)
        await state.updateAutoListStatus(itemId: "al-1", status: "done")
        #expect(state.autoListItems.first?.status == "done")

        // Pillar 3: Playbooks
        await state.loadPlaybooks()
        #expect(state.playbooks.count == 1)
        await state.togglePlaybook(id: "pb-1", enabled: false)
        #expect(state.playbooks.first?.enabled == false)
        await state.updatePlaybook(
            id: "pb-1",
            title: "Updated Checklist",
            description: "Updated description",
            triggers: ["pre-release"],
            steps: ["Run tests"]
        )
        #expect(state.playbooks.first?.title == "Updated Checklist")

        let exported = await state.exportPlaybook(id: "pb-1")
        #expect(exported?.redactionReport.redactedCount == 2)
        #expect(state.infoBanner?.contains("2 personal items redacted") == true)

        let imported = await state.importPlaybook(jsonData: Data(#"{"schema_version":1}"#.utf8))
        #expect(imported?.playbook.id == "imported-team-playbook")
        #expect(state.playbooks.contains { $0.id == "imported-team-playbook" })

        // Pillar 4: Data Sources & Calendar
        await state.loadDataSources()
        #expect(state.dataSources?.calendarEventsCount == 8)

        await state.importSourceFolder(path: "/Users/tester/Notes", sourceKind: "obsidian")
        #expect(state.dataSources?.totalImportedDocs == 26)

        await state.syncCalendar(daysBack: 14, daysForward: 7)
        #expect(state.dataSources?.calendarEventsCount == 15)
        #expect(state.infoBanner?.contains("Synced 7 calendar events") == true)
    }
}
