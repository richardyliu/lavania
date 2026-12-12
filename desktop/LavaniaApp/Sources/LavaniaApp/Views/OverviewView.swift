import AppKit
import LavaniaAppCore
import SwiftUI

struct OverviewView: View {
    @Bindable var appState: AppState
    @State private var humanMdPreview: String = ""
    @State private var copiedHumanPath = false

    private let metricColumns = [
        GridItem(.adaptive(minimum: 210, maximum: 320), spacing: 14)
    ]

    private let geometryColumns = [
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Overview",
                    subtitle: "Local Personal Database, Edge Sidecar, and Zero-Leak Privacy Runtime"
                ) {
                    headerActions
                }

                if let overview = appState.overview, appState.daemonReachable {
                    healthMetricsGrid(overview: overview)
                    modelGeometryCard(overview: overview)
                    humanMarkdownCard(overview: overview)
                    runtimeSummaryCard(overview: overview)
                } else {
                    OfflineDaemonCard(
                        title: "Lavania Daemon Is Offline",
                        message: "Start the local loopback daemon on \(appState.baseURL.absoluteString) to inspect live hardware tiering, privacy firewall telemetry, and your 3D Personal Model.",
                        isBusy: appState.isBusyAction,
                        onStartDaemon: {
                            Task { await appState.startLocalDaemon() }
                        },
                        onRetry: {
                            Task { await appState.refreshAll() }
                        }
                    )
                }
            }
            .padding(LavaniaTheme.pagePadding)
        }
        .task(id: appState.overview?.humanMdPath ?? "") {
            await loadHumanMarkdownPreview()
        }
    }

    private var headerActions: some View {
        HStack(spacing: 8) {
            if appState.daemonReachable {
                Button {
                    Task { await appState.triggerModelBuild() }
                } label: {
                    Label("Build Model", systemImage: "hammer")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isBusyAction)

                Button {
                    Task { await appState.toggleCapturePause() }
                } label: {
                    Label(
                        appState.overview?.capturePaused == true ? "Resume Capture" : "Pause Capture",
                        systemImage: appState.overview?.capturePaused == true ? "play.fill" : "pause.fill"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)

                Button {
                    Task { await appState.stopLocalDaemon() }
                } label: {
                    Label("Stop Daemon", systemImage: "stop.circle")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isBusyAction)
            } else {
                Button {
                    Task { await appState.startLocalDaemon() }
                } label: {
                    Label("Start Daemon", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        }
    }

    private func healthMetricsGrid(overview: DesktopOverview) -> some View {
        LazyVGrid(columns: metricColumns, spacing: 14) {
            MetricTile(
                title: "Daemon Runtime",
                value: overview.daemonRunning ? "Running" : "Stopped",
                detail: overview.daemonPid.map { "PID \($0) · v\(overview.daemonVersion)" } ?? "v\(overview.daemonVersion)",
                systemImage: "server.rack",
                statusLevel: overview.daemonRunning ? .active : .offline
            )

            MetricTile(
                title: "Capture Pipeline",
                value: overview.capturePaused ? "Paused" : overview.captureState.capitalized,
                detail: overview.permissions.ocrReady
                    ? "OCR Ready (\(overview.permissions.ocrBackend))"
                    : "OCR Unavailable",
                systemImage: "record.circle",
                statusLevel: overview.capturePaused ? .warning : (overview.captureState.lowercased() == "active" ? .active : .warning)
            )

            MetricTile(
                title: "Hardware & Edge",
                value: "Tier \(overview.hardware.tier)",
                detail: edgeDetailText(overview: overview),
                systemImage: "cpu",
                statusLevel: overview.edge.running ? (overview.edge.healthy ? .active : .warning) : .neutral
            )

            MetricTile(
                title: "Privacy Firewall",
                value: overview.privacy.failClosed ? "Fail-Closed" : "Open Policy",
                detail: "\(overview.privacy.vaultTotalEntries) vaulted entries · L0/L1/L2",
                systemImage: "lock.shield",
                statusLevel: overview.privacy.failClosed ? .active : .offline
            )
        }
    }

    private func edgeDetailText(overview: DesktopOverview) -> String {
        if overview.edge.running {
            let latency = LavaniaTheme.formatLatency(overview.edge.latencyMs)
            return "\(overview.edge.backend) · \(latency)"
        }
        return "\(overview.hardware.chipBrand) · Sidecar idle"
    }

    private func modelGeometryCard(overview: DesktopOverview) -> some View {
        SurfaceCard(
            title: "Personal Model Geometry",
            subtitle: overview.modelCounts.lastBuildAt.map { "Last build: \($0)" } ?? "No model build recorded yet",
            systemImage: "sparkles"
        ) {
            HStack(spacing: 8) {
                Button {
                    appState.selectedSection = .constellation
                } label: {
                    Label("Open 3D Constellation", systemImage: "cube.transparent")
                }
                .buttonStyle(.borderedProminent)

                Button {
                    Task { await appState.triggerModelBuild() }
                } label: {
                    Label("Rebuild Now", systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isBusyAction)
            }
        } content: {
            LazyVGrid(columns: geometryColumns, spacing: 10) {
                geometryBadge(title: "Points", count: overview.modelCounts.points, caption: "Raw observations")
                geometryBadge(title: "Lines", count: overview.modelCounts.lines, caption: "Session threads")
                geometryBadge(title: "Faces", count: overview.modelCounts.faces, caption: "Active projects")
                geometryBadge(title: "Volumes", count: overview.modelCounts.volumes, caption: "Core domains")
                geometryBadge(title: "Root", count: overview.modelCounts.root, caption: "Identity anchor")
            }
        }
    }

    private func geometryBadge(title: String, count: Int, caption: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text("\(count)")
                .font(.title2.weight(.bold).monospacedDigit())
                .foregroundStyle(.primary)
            Text(caption)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func humanMarkdownCard(overview: DesktopOverview) -> some View {
        SurfaceCard(
            title: "HUMAN.md Living Context",
            subtitle: overview.humanMdExists
                ? "\(LavaniaTheme.formatBytes(overview.humanMdBytes)) · \(overview.humanMdPath)"
                : "Not generated yet · \(overview.humanMdPath)",
            systemImage: "doc.text"
        ) {
            HStack(spacing: 8) {
                Button {
                    LavaniaTheme.copyToPasteboard(overview.humanMdPath)
                    copiedHumanPath = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedHumanPath = false
                    }
                } label: {
                    Label(copiedHumanPath ? "Copied Path" : "Copy Path", systemImage: copiedHumanPath ? "checkmark" : "doc.on.doc")
                }
                .buttonStyle(.bordered)

                if overview.humanMdExists {
                    Button {
                        LavaniaTheme.revealInFinder(path: overview.humanMdPath)
                    } label: {
                        Label("Reveal in Finder", systemImage: "folder")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        LavaniaTheme.openFile(path: overview.humanMdPath)
                    } label: {
                        Label("Open", systemImage: "arrow.up.right.square")
                    }
                    .buttonStyle(.bordered)
                }
            }
        } content: {
            if overview.humanMdExists {
                ScrollView {
                    Text(humanMdPreview.isEmpty ? "Loading HUMAN.md preview..." : humanMdPreview)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(12)
                }
                .frame(minHeight: 120, maxHeight: 220)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(LavaniaTheme.codeSurface)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                )
            } else {
                Text("Run a Personal Model build to synthesize your local HUMAN.md profile. It stays strictly on-device with 0600 permissions.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func runtimeSummaryCard(overview: DesktopOverview) -> some View {
        SurfaceCard(
            title: "Runtime & Readiness",
            subtitle: "Quick health checks across local permissions and daemon environment",
            systemImage: "checkmark.shield"
        ) {
            VStack(spacing: 10) {
                KeyValueRow(label: "Runtime Source", value: appState.runtimeSourceDescription, monospaced: true)
                Divider()
                KeyValueRow(label: "Control Plane Endpoint", value: appState.baseURL.absoluteString, monospaced: true)
                Divider()
                HStack {
                    Text("macOS Permissions")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    HStack(spacing: 8) {
                        StatusBadge(
                            text: overview.permissions.accessibility ? "Accessibility Ready" : "Accessibility Missing",
                            level: overview.permissions.accessibility ? .active : .warning
                        )
                        StatusBadge(
                            text: overview.permissions.screenRecording ? "Screen Recording Ready" : "Screen Recording Missing",
                            level: overview.permissions.screenRecording ? .active : .warning
                        )
                        Button("Manage") {
                            appState.selectedSection = .permissions
                        }
                        .buttonStyle(.link)
                    }
                }
            }
        }
    }

    private func loadHumanMarkdownPreview() async {
        guard let overview = appState.overview, overview.humanMdExists else {
            humanMdPreview = ""
            return
        }
        let path = overview.humanMdPath
        guard !path.isEmpty else { return }

        let loadedText = await Task.detached(priority: .utility) { () -> String in
            let url = URL(fileURLWithPath: path)
            guard let content = try? String(contentsOf: url, encoding: .utf8) else {
                return "Unable to read local HUMAN.md preview."
            }
            let lines = content.split(separator: "\n", omittingEmptySubsequences: false)
            let previewLines = lines.prefix(36).joined(separator: "\n")
            if lines.count > 36 {
                return previewLines + "\n\n... (\(lines.count - 36) more lines — click Open to view full file)"
            }
            return previewLines
        }.value

        humanMdPreview = loadedText
    }
}
