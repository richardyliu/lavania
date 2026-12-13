import AppKit
import LavaniaAppCore
import SwiftUI

struct MenuBarView: View {
    @Bindable var appState: AppState
    @Environment(\.openWindow) private var openWindow
    @State private var copiedMCPConfig = false

    private var statusLevel: LavaniaStatusLevel {
        LavaniaTheme.statusLevel(daemonReachable: appState.daemonReachable, overview: appState.overview)
    }

    private var statusText: String {
        LavaniaTheme.statusLabel(daemonReachable: appState.daemonReachable, overview: appState.overview)
    }

    private var totalModelNodes: Int {
        guard let counts = appState.overview?.modelCounts else {
            return 0
        }
        return counts.points + counts.lines + counts.faces + counts.volumes + counts.root
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if !appState.pendingKnocks.isEmpty {
                pendingKnocksSection
                Divider()
            }

            headerSection

            hardwarePillSection

            if let overview = appState.overview, appState.daemonReachable {
                quickMetricsSection(overview: overview)
            } else {
                Text("Local daemon is currently unreachable at \(appState.baseURL.absoluteString).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            actionsSection

            Divider()

            footerSection
        }
        .padding(14)
        .frame(width: 344)
        .task {
            if appState.overview == nil {
                await appState.refreshAll()
            } else {
                await appState.refreshKnocks()
            }
        }
    }

    private var pendingKnocksSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.orange)
                Text("Agent Knock Request\(appState.pendingKnocks.count == 1 ? "" : "s")")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.primary)
                PillTag(
                    text: "\(appState.pendingKnocks.count) pending",
                    tint: .orange
                )
                Spacer(minLength: 4)
                Button("Manage") {
                    appState.selectedSection = .agents
                    openMainWindow()
                }
                .buttonStyle(.borderless)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.orange)
            }

            if appState.pendingKnocks.count > 2 {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(appState.pendingKnocks, id: \.id) { knock in
                            pendingKnockCard(knock)
                        }
                    }
                }
                .frame(maxHeight: 240)
            } else {
                VStack(spacing: 8) {
                    ForEach(appState.pendingKnocks, id: \.id) { knock in
                        pendingKnockCard(knock)
                    }
                }
            }
        }
    }

    private func pendingKnockCard(_ knock: KnockRequest) -> some View {
        let remainingSecs = Int(max(0, knock.remainingSeconds.rounded()))
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 6) {
                Text(knock.agentName.isEmpty ? knock.agentId : knock.agentName)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                PillTag(
                    text: domainDisplayName(knock.requestedDomain),
                    systemImage: "lock.open",
                    tint: .orange
                )

                Spacer(minLength: 4)

                Text("\(remainingSecs)s")
                    .font(.caption2.weight(.bold).monospacedDigit())
                    .foregroundStyle(remainingSecs <= 15 ? .red : .orange)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(
                        Capsule()
                            .fill((remainingSecs <= 15 ? Color.red : Color.orange).opacity(0.14))
                    )
            }

            if !knock.queryPreview.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(knock.queryPreview)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack(spacing: 6) {
                Button {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "approved_once")
                    }
                } label: {
                    Text("Allow Once")
                        .font(.caption2.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(appState.isBusyAction)

                Button {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "approved_domain")
                    }
                } label: {
                    Text("Allow Domain")
                        .font(.caption2.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .tint(.green)
                .controlSize(.small)
                .disabled(appState.isBusyAction)

                Button(role: .destructive) {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "denied")
                    }
                } label: {
                    Text("Deny")
                        .font(.caption2.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .controlSize(.small)
                .disabled(appState.isBusyAction)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.orange.opacity(0.10))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.55), lineWidth: 1.25)
        )
    }

    private func domainDisplayName(_ domain: String) -> String {
        switch domain.lowercased() {
        case "work":
            return "Work"
        case "personal":
            return "Personal"
        case "calendar":
            return "Calendar"
        case "health":
            return "Health"
        case "playbooks":
            return "Playbooks"
        case "raw_captures":
            return "Raw Captures"
        default:
            return domain.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("Lavania")
                        .font(.headline)
                    if let version = appState.overview?.daemonVersion, !version.isEmpty {
                        Text("v\(version)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                Text("Local Context & Privacy Runtime")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 8)

            StatusBadge(text: statusText, level: statusLevel)
        }
    }

    private var hardwarePillSection: some View {
        HStack(spacing: 8) {
            PillTag(
                text: LavaniaTheme.tierPillText(overview: appState.overview),
                systemImage: "cpu",
                tint: .accentColor
            )

            Spacer(minLength: 4)

            if let edge = appState.overview?.edge {
                let edgeLevel: LavaniaStatusLevel = edge.running ? (edge.healthy ? .active : .warning) : .neutral
                StatusBadge(
                    text: edge.running ? (edge.healthy ? "Edge Ready" : "Edge Degraded") : "Edge Idle",
                    level: edgeLevel
                )
            }
        }
    }

    private func quickMetricsSection(overview: DesktopOverview) -> some View {
        HStack(spacing: 8) {
            compactStat(label: "Nodes", value: "\(totalModelNodes)")
            compactStat(label: "Vault", value: "\(overview.privacy.vaultTotalEntries)")
            compactStat(
                label: "Firewall",
                value: overview.privacy.failClosed ? "Fail-Closed" : "Open"
            )
        }
    }

    private func compactStat(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private var actionsSection: some View {
        VStack(spacing: 6) {
            if appState.daemonReachable {
                menuActionButton(
                    title: appState.overview?.capturePaused == true ? "Resume Capture" : "Pause Capture",
                    systemImage: appState.overview?.capturePaused == true ? "play.circle.fill" : "pause.circle.fill",
                    isProminent: true,
                    isDisabled: appState.isBusyAction
                ) {
                    Task {
                        await appState.toggleCapturePause()
                    }
                }
            } else {
                menuActionButton(
                    title: "Start Local Daemon",
                    systemImage: "play.fill",
                    isProminent: true,
                    isDisabled: appState.isBusyAction
                ) {
                    Task {
                        await appState.startLocalDaemon()
                    }
                }
            }

            menuActionButton(
                title: "Ask Lavania",
                systemImage: "sparkles"
            ) {
                appState.selectedSection = .ask
                openMainWindow()
            }

            menuActionButton(
                title: "Daily Brief",
                systemImage: "checklist"
            ) {
                appState.selectedSection = .brief
                openMainWindow()
            }

            menuActionButton(
                title: "Open Lavania Window",
                systemImage: "macwindow"
            ) {
                openMainWindow()
            }

            menuActionButton(
                title: "Open 3D Constellation",
                systemImage: "globe"
            ) {
                appState.selectedSection = .constellation
                openMainWindow()
            }

            menuActionButton(
                title: copiedMCPConfig ? "Copied Generic MCP Config" : "Copy Generic MCP Config",
                systemImage: copiedMCPConfig ? "checkmark.circle.fill" : "doc.on.doc"
            ) {
                copyGenericMCPConfig()
            }
        }
    }

    private var footerSection: some View {
        HStack(spacing: 8) {
            if let lastRefreshedAt = appState.lastRefreshedAt {
                Text("Updated \(lastRefreshedAt.formatted(date: .omitted, time: .shortened))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                Text("Not synced yet")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 4)

            Button {
                Task {
                    await appState.refreshAll()
                }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.caption)
            }
            .buttonStyle(.borderless)
            .disabled(appState.isLoading)
            .help("Refresh status")

            Button("Quit Lavania") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.borderless)
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)
        }
    }

    private func menuActionButton(
        title: String,
        systemImage: String,
        isProminent: Bool = false,
        isDisabled: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .frame(width: 16)
                Text(title)
                    .font(.subheadline.weight(.medium))
                Spacer()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(isProminent ? Color.accentColor.opacity(0.16) : LavaniaTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(
                    isProminent ? Color.accentColor.opacity(0.35) : LavaniaTheme.cardBorder,
                    lineWidth: 1
                )
        )
        .disabled(isDisabled)
        .opacity(isDisabled ? 0.55 : 1.0)
    }

    private func openMainWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }

    private func copyGenericMCPConfig() {
        let json = appState.mcpClients?.genericConfigJson ?? """
        {
          "mcpServers": {
            "lavania": {
              "command": "lavania",
              "args": ["mcp"]
            }
          }
        }
        """
        LavaniaTheme.copyToPasteboard(json)
        copiedMCPConfig = true
        Task {
            try? await Task.sleep(for: .seconds(2))
            copiedMCPConfig = false
        }
    }
}
