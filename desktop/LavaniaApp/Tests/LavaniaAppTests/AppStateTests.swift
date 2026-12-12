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

    @Test("Exposes complete English metadata for all DesktopSection cases")
    func desktopSectionMetadataIsCompleteAndEnglish() {
        #expect(DesktopSection.allCases.count == 7)
        for section in DesktopSection.allCases {
            #expect(!section.id.isEmpty)
            #expect(!section.title.isEmpty)
            #expect(!section.systemImage.isEmpty)
        }
    }
}
