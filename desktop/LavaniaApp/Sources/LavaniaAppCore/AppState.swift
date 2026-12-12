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

    public func startPolling(intervalSeconds: TimeInterval = 5.0) {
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

    // MARK: - Private Helpers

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
