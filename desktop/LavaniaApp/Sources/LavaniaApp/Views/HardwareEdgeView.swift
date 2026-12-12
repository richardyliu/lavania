import LavaniaAppCore
import SwiftUI

struct HardwareEdgeView: View {
    @Bindable var appState: AppState

    private let tierOptions: [(id: String, label: String)] = [
        ("auto", "Auto"),
        ("S", "S"),
        ("M", "M"),
        ("L", "L"),
        ("XL", "XL")
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Hardware & Edge Inference",
                    subtitle: "Adaptive S/M/L/XL Hardware Tiering and Process-Isolated Liquid AI (LFM) Sidecar"
                ) {
                    if let overview = appState.overview, appState.daemonReachable {
                        PillTag(
                            text: LavaniaTheme.tierPillText(overview: overview),
                            systemImage: "cpu",
                            tint: .accentColor
                        )
                    }
                }

                if let overview = appState.overview, appState.daemonReachable {
                    hardwareCard(hardware: overview.hardware)
                    tierSelectorCard(hardware: overview.hardware)
                    edgeSidecarCard(edge: overview.edge, hardware: overview.hardware)
                    weightCatalogCard(catalog: overview.edge.catalog)
                } else {
                    OfflineDaemonCard(
                        title: "Hardware & Edge Telemetry Unavailable",
                        message: "Start the local Lavania daemon to view live Apple Silicon telemetry, adjust hardware tier overrides, or manage the Liquid AI Edge Sidecar.",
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
    }

    private func hardwareCard(hardware: HardwareProfilePayload) -> some View {
        let usedRam = max(0.0, hardware.totalRamGb - hardware.availableRamGb)
        let ramRatio = hardware.totalRamGb > 0 ? min(1.0, usedRam / hardware.totalRamGb) : 0.0

        return SurfaceCard(
            title: "Host Hardware & Thermal Guard",
            subtitle: "\(hardware.chipBrand) · \(hardware.osName) (\(hardware.arch))",
            systemImage: "desktopcomputer"
        ) {
            StatusBadge(
                text: hardware.heavyJobAllowed ? "Heavy Jobs Allowed" : "Heavy Jobs Guarded",
                level: hardware.heavyJobAllowed ? .active : .warning,
                systemImage: hardware.heavyJobAllowed ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
            )
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    if hardware.hasMetal {
                        PillTag(text: "Apple Metal", systemImage: "bolt.fill", tint: .green)
                    }
                    if hardware.hasNpu {
                        PillTag(text: "Neural Engine", systemImage: "brain", tint: .accentColor)
                    }
                    if hardware.hasCuda {
                        PillTag(text: "CUDA", systemImage: "memorychip", tint: .green)
                    }
                    PillTag(
                        text: hardware.onAcPower ? "AC Power" : "Battery Power",
                        systemImage: hardware.onAcPower ? "powerplug.fill" : "battery.50",
                        tint: hardware.onAcPower ? .green : .orange
                    )
                    PillTag(
                        text: "Memory Pressure: \(hardware.memoryPressure.capitalized)",
                        systemImage: "gauge.medium",
                        tint: pressureTint(hardware.memoryPressure)
                    )
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Unified Memory")
                            .font(.subheadline.weight(.medium))
                        Spacer()
                        Text(
                            "\(LavaniaTheme.formatGigabytes(hardware.availableRamGb)) available of \(LavaniaTheme.formatGigabytes(hardware.totalRamGb))"
                        )
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    }
                    ProgressView(value: ramRatio)
                        .tint(ramRatio > 0.85 ? .orange : .accentColor)
                }

                Divider()

                HStack(alignment: .top, spacing: 24) {
                    VStack(spacing: 8) {
                        KeyValueRow(label: "Free Disk Space", value: LavaniaTheme.formatGigabytes(hardware.diskFreeGb))
                        KeyValueRow(
                            label: "Resident RAM Budget",
                            value: LavaniaTheme.formatMegabytes(Double(hardware.ramResidentBudgetMb))
                        )
                        KeyValueRow(
                            label: "Batch Peak Budget",
                            value: LavaniaTheme.formatMegabytes(Double(hardware.ramBatchPeakBudgetMb))
                        )
                    }
                    .frame(maxWidth: .infinity)

                    Divider()

                    VStack(spacing: 8) {
                        KeyValueRow(label: "Heavy-Job Action", value: hardware.heavyJobAction, monospaced: true)
                        KeyValueRow(label: "Guard Reason", value: hardware.heavyJobReason)
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private func tierSelectorCard(hardware: HardwareProfilePayload) -> some View {
        let normalizedOverride = normalizedTierSelection(hardware.tierOverride)
        let tierBinding = Binding<String>(
            get: { normalizedOverride },
            set: { newTier in
                guard newTier != normalizedOverride else { return }
                Task {
                    await appState.setHardwareTier(newTier)
                }
            }
        )

        return SurfaceCard(
            title: "Hardware Tier Routing",
            subtitle: "Resolved Tier \(hardware.tier) (\(hardware.tierLabel)) · Persisted in config.toml",
            systemImage: "slider.horizontal.3"
        ) {
            if appState.isBusyAction {
                ProgressView()
                    .controlSize(.small)
            }
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    Text("Tier Override")
                        .font(.subheadline.weight(.medium))
                    Picker("Hardware Tier", selection: tierBinding) {
                        ForEach(tierOptions, id: \.id) { option in
                            Text(option.label).tag(option.id)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .disabled(appState.isBusyAction)
                    .frame(maxWidth: 340)
                    Spacer()
                }

                Divider()

                HStack(alignment: .top, spacing: 24) {
                    VStack(spacing: 8) {
                        KeyValueRow(label: "Edge Model", value: hardware.edgeModel, monospaced: true)
                        KeyValueRow(label: "Fast PII Model", value: hardware.edgeFastPiiModel ?? "—", monospaced: true)
                        KeyValueRow(label: "Edge Backend", value: hardware.edgeBackend, monospaced: true)
                    }
                    .frame(maxWidth: .infinity)

                    Divider()

                    VStack(spacing: 8) {
                        KeyValueRow(label: "Embedding Model", value: hardware.embeddingModel ?? "—", monospaced: true)
                        KeyValueRow(label: "Tier-2 Default Mode", value: hardware.tier2DefaultMode, monospaced: true)
                        KeyValueRow(label: "Tier-2 Local Model", value: hardware.tier2LocalModel ?? "—", monospaced: true)
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private func edgeSidecarCard(edge: EdgeStatusPayload, hardware: HardwareProfilePayload) -> some View {
        let sidecarLevel: LavaniaStatusLevel = {
            if !edge.enabled { return .neutral }
            if edge.running && edge.healthy { return .active }
            if edge.running { return .warning }
            return .offline
        }()

        let sidecarStatusText: String = {
            if !edge.enabled { return "Disabled" }
            if edge.running && edge.healthy { return "Running & Healthy" }
            if edge.running { return "Running (Degraded)" }
            return "Stopped"
        }()

        let tierArgument: String? = {
            let override = normalizedTierSelection(hardware.tierOverride)
            return override == "auto" ? nil : override
        }()

        return SurfaceCard(
            title: "Liquid AI Edge Sidecar",
            subtitle: "Process-isolated loopback inference server (\(edge.loopbackUrl))",
            systemImage: "waveform.path.ecg"
        ) {
            StatusBadge(text: sidecarStatusText, level: sidecarLevel)
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Button {
                        Task { await appState.startEdgeSidecar() }
                    } label: {
                        Label("Start", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBusyAction || edge.running)

                    Button {
                        Task { await appState.stopEdgeSidecar() }
                    } label: {
                        Label("Stop", systemImage: "stop.fill")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isBusyAction || !edge.running)

                    Button {
                        Task { await appState.refreshAll() }
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isLoading)

                    Divider()
                        .frame(height: 20)

                    Button {
                        Task { await appState.pullEdgeWeights(dryRun: true, tier: tierArgument) }
                    } label: {
                        Label("Dry-Run Pull Plan", systemImage: "list.bullet.clipboard")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isBusyAction)

                    Button {
                        Task { await appState.pullEdgeWeights(dryRun: false, tier: tierArgument) }
                    } label: {
                        Label("Download Weights", systemImage: "arrow.down.circle")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isBusyAction)

                    Spacer()
                }

                Divider()

                HStack(alignment: .top, spacing: 24) {
                    VStack(spacing: 8) {
                        KeyValueRow(label: "Backend", value: edge.backend, monospaced: true)
                        KeyValueRow(label: "Active Model", value: edge.modelId, monospaced: true)
                        KeyValueRow(label: "Loopback Endpoint", value: edge.loopbackUrl, monospaced: true)
                        KeyValueRow(label: "Weights Ready", value: edge.weightsDownloaded ? "Yes" : "No")
                    }
                    .frame(maxWidth: .infinity)

                    Divider()

                    VStack(spacing: 8) {
                        KeyValueRow(label: "Process PID", value: edge.pid.map(String.init) ?? "—")
                        KeyValueRow(
                            label: "Sidecar RSS",
                            value: edge.rssMb.map { LavaniaTheme.formatMegabytes($0) } ?? "—"
                        )
                        KeyValueRow(label: "Health Latency", value: LavaniaTheme.formatLatency(edge.latencyMs))
                        KeyValueRow(
                            label: "Idle Eviction",
                            value: edge.idleEvictSeconds.map { "\($0) s" } ?? "Disabled"
                        )
                    }
                    .frame(maxWidth: .infinity)
                }

                if let pull = appState.lastEdgePull {
                    edgePullSummaryBox(pull: pull)
                }
            }
        }
    }

    private func edgePullSummaryBox(pull: EdgePullPayload) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text(pull.dryRun ? "Dry-Run Weight Pull Plan" : "Weight Download Result")
                    .font(.subheadline.weight(.semibold))
                PillTag(text: "Tier \(pull.tier)", tint: .accentColor)
                StatusBadge(
                    text: pull.verified ? "Verified" : "Unverified",
                    level: pull.verified ? .active : .warning
                )
            }

            if !pull.message.isEmpty {
                Text(pull.message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if !pull.plannedFiles.isEmpty {
                Text("Planned files: \(pull.plannedFiles.joined(separator: ", "))")
                    .font(.caption.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
            }

            if !pull.downloadedFiles.isEmpty {
                Text("Downloaded files: \(pull.downloadedFiles.joined(separator: ", "))")
                    .font(.caption.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func weightCatalogCard(catalog: [EdgeWeightItem]) -> some View {
        SurfaceCard(
            title: "Edge Weight Catalog",
            subtitle: "Verified local checkpoints managed for the Liquid AI Edge Sidecar",
            systemImage: "square.stack.3d.up"
        ) {
            if catalog.isEmpty {
                Text("No edge weight catalog entries reported by the daemon.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 0) {
                    HStack(spacing: 12) {
                        Text("Model")
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text("Backend")
                            .frame(width: 96, alignment: .leading)
                        Text("Size")
                            .frame(width: 82, alignment: .trailing)
                        Text("Status")
                            .frame(width: 126, alignment: .trailing)
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)

                    Divider()

                    ForEach(catalog) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.modelId)
                                        .font(.subheadline.weight(.medium))
                                    Text(item.filename)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)

                                Text(item.backend)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 96, alignment: .leading)

                                Text(LavaniaTheme.formatMegabytes(item.sizeHintMb))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 82, alignment: .trailing)

                                HStack(spacing: 6) {
                                    StatusBadge(
                                        text: item.downloaded ? "Downloaded" : "Pending",
                                        level: item.downloaded ? .active : .neutral
                                    )
                                    if item.downloaded, let path = item.localPath, !path.isEmpty {
                                        Button {
                                            LavaniaTheme.revealInFinder(path: path)
                                        } label: {
                                            Image(systemName: "folder")
                                        }
                                        .buttonStyle(.borderless)
                                        .help("Reveal weight file in Finder")
                                    }
                                }
                                .frame(width: 126, alignment: .trailing)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)

                        if item.id != catalog.last?.id {
                            Divider()
                        }
                    }
                }
            }
        }
    }

    private func normalizedTierSelection(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed.lowercased() == "auto" {
            return "auto"
        }
        return trimmed.uppercased()
    }

    private func pressureTint(_ pressure: String) -> Color {
        switch pressure.lowercased() {
        case "nominal", "normal", "low":
            return .green
        case "warning", "moderate", "elevated":
            return .orange
        case "critical", "high":
            return .red
        default:
            return .secondary
        }
    }
}
