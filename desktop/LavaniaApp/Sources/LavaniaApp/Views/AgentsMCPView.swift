import LavaniaAppCore
import SwiftUI

struct AgentsMCPView: View {
    @Bindable var appState: AppState
    @State private var copiedGenericJSON = false

    private let clientColumns = [
        GridItem(.adaptive(minimum: 300, maximum: 480), spacing: 14)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Agents & MCP",
                    subtitle: "One-Click Local Integration for Coding Agents and Desktop AI Clients"
                ) {
                    Button {
                        Task { await appState.refreshAll() }
                    } label: {
                        Label("Rescan Clients", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isLoading)
                }

                if let payload = appState.mcpClients, appState.daemonReachable {
                    clientsGrid(clients: payload.clients)
                    genericConfigCard(json: payload.genericConfigJson)
                } else {
                    OfflineDaemonCard(
                        title: "MCP Client Discovery Unavailable",
                        message: "Start the local Lavania daemon to detect installed coding agents (Claude Code, Codex, Cursor Agent, Claude Desktop, OpenCode) and configure bounded MCP access.",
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

    private func clientsGrid(clients: [MCPClientItem]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Supported Local MCP Clients")
                .font(.headline)

            if clients.isEmpty {
                SurfaceCard {
                    Text("No MCP client definitions were returned by the daemon.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else {
                LazyVGrid(columns: clientColumns, spacing: 14) {
                    ForEach(clients) { client in
                        clientCard(client)
                    }
                }
            }
        }
    }

    private func clientCard(_ client: MCPClientItem) -> some View {
        let statusLevel: LavaniaStatusLevel = {
            if client.installed { return .active }
            if client.detected { return .warning }
            return .neutral
        }()

        let statusText: String = {
            if client.installed { return "Connected" }
            if client.detected { return "Detected" }
            return "Not Detected"
        }()

        return SurfaceCard(
            title: client.name,
            subtitle: client.statusDetail,
            systemImage: iconName(for: client.id)
        ) {
            StatusBadge(text: statusText, level: statusLevel)
        } content: {
            VStack(alignment: .leading, spacing: 10) {
                if let configPath = client.configPath, !configPath.isEmpty {
                    HStack(spacing: 6) {
                        Text(configPath)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Spacer()
                        Button {
                            LavaniaTheme.revealInFinder(path: configPath)
                        } label: {
                            Image(systemName: "folder")
                                .font(.caption)
                        }
                        .buttonStyle(.borderless)
                        .help("Reveal client configuration file in Finder")
                    }
                }

                HStack(spacing: 8) {
                    Button {
                        Task {
                            await appState.installMCPClient(client.id)
                        }
                    } label: {
                        Label(
                            client.installed ? "Reinstall / Verify" : "Connect \(client.name)",
                            systemImage: client.installed ? "arrow.clockwise.circle" : "link.badge.plus"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBusyAction)

                    Spacer()
                }
            }
        }
    }

    private func genericConfigCard(json: String) -> some View {
        SurfaceCard(
            title: "Generic MCP Configuration",
            subtitle: "Copy this JSON snippet into any MCP-compatible desktop client or agent runner",
            systemImage: "curlybraces"
        ) {
            Button {
                LavaniaTheme.copyToPasteboard(json)
                copiedGenericJSON = true
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    copiedGenericJSON = false
                }
            } label: {
                Label(
                    copiedGenericJSON ? "Copied JSON" : "Copy Generic MCP JSON",
                    systemImage: copiedGenericJSON ? "checkmark" : "doc.on.doc"
                )
            }
            .buttonStyle(.borderedProminent)
        } content: {
            ScrollView {
                Text(json)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(12)
            }
            .frame(minHeight: 110, maxHeight: 220)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(LavaniaTheme.codeSurface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
            )
        }
    }

    private func iconName(for clientId: String) -> String {
        switch clientId.lowercased() {
        case "claude-code", "claude-desktop":
            return "terminal"
        case "codex":
            return "chevron.left.forwardslash.chevron.right"
        case "cursor-agent":
            return "cursorarrow.rays"
        case "opencode":
            return "hammer"
        default:
            return "puzzlepiece.extension"
        }
    }
}
