import LavaniaAppCore
import SwiftUI

struct AgentsMCPView: View {
    @Bindable var appState: AppState

    @State private var selectedTab: AgentsTab = .connectedAgents
    @State private var copiedGenericJSON = false
    @State private var copiedClaudeRules = false
    @State private var copiedCursorRules = false
    @State private var copiedRaycastScript = false
    @State private var editingPolicyItem: PolicyEditItem?
    @State private var issuedTokenItem: IssuedTokenSheetItem?
    @State private var pendingRevokePolicy: AgentAccessPolicy?
    @State private var showRevokeStepOne = false
    @State private var showRevokeStepTwo = false
    @State private var didApplyInitialKnockFocus = false

    private let clientColumns = [
        GridItem(.adaptive(minimum: 300, maximum: 480), spacing: 14)
    ]

    private enum AgentsTab: String, CaseIterable, Identifiable {
        case connectedAgents = "Connected Agents"
        case accessPolicies = "Access Policies & Knocks"
        case auditLog = "Audit Log"

        var id: String { rawValue }
    }

    private struct PolicyEditItem: Identifiable {
        let id: String
        let policy: AgentAccessPolicy

        init(policy: AgentAccessPolicy) {
            self.id = policy.agentId
            self.policy = policy
        }
    }

    private struct IssuedTokenSheetItem: Identifiable {
        let id = UUID()
        let payload: AgentTokenIssuePayload
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Agents & MCP",
                    subtitle: "Connect Local Coding Agents, Enforce Scoped Access Policies, and Approve Live Knocks"
                ) {
                    HStack(spacing: 8) {
                        if !appState.pendingKnocks.isEmpty {
                            Button {
                                selectedTab = .accessPolicies
                            } label: {
                                StatusBadge(
                                    text: "\(appState.pendingKnocks.count) Pending Knock\(appState.pendingKnocks.count == 1 ? "" : "s")",
                                    level: .warning,
                                    systemImage: "exclamationmark.shield.fill"
                                )
                            }
                            .buttonStyle(.plain)
                        }

                        Button {
                            Task {
                                await appState.refreshAll()
                                if appState.daemonReachable {
                                    await appState.loadAccessControl()
                                }
                            }
                        } label: {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        .disabled(appState.isLoading)
                    }
                }

                Picker("Visitor Access Control Tabs", selection: $selectedTab) {
                    ForEach(AgentsTab.allCases) { tab in
                        Text(tabTitle(for: tab)).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                if appState.daemonReachable {
                    switch selectedTab {
                    case .connectedAgents:
                        connectedAgentsTab
                    case .accessPolicies:
                        accessPoliciesAndKnocksTab
                    case .auditLog:
                        auditLogTab
                    }
                } else {
                    OfflineDaemonCard(
                        title: "Agent Access Control Unavailable",
                        message: "Start the local Lavania daemon to discover installed coding agents (Claude Code, Codex, Cursor Agent, Claude Desktop, OpenCode), manage scoped tokens, and handle live knock approvals.",
                        isBusy: appState.isBusyAction,
                        onStartDaemon: {
                            Task {
                                await appState.startLocalDaemon()
                                if appState.daemonReachable {
                                    await appState.loadAccessControl()
                                }
                            }
                        },
                        onRetry: {
                            Task {
                                await appState.refreshAll()
                                if appState.daemonReachable {
                                    await appState.loadAccessControl()
                                }
                            }
                        }
                    )
                }
            }
            .padding(LavaniaTheme.pagePadding)
        }
        .task {
            if appState.daemonReachable {
                await appState.loadAccessControl()
            }
            if !didApplyInitialKnockFocus {
                didApplyInitialKnockFocus = true
                if !appState.pendingKnocks.isEmpty {
                    selectedTab = .accessPolicies
                }
            }
        }
        .onChange(of: selectedTab) { _, newTab in
            guard appState.daemonReachable else { return }
            if newTab == .accessPolicies || newTab == .auditLog {
                Task {
                    await appState.loadAccessControl()
                }
            }
        }
        .sheet(item: $editingPolicyItem) { item in
            AgentPolicyEditorSheet(
                policy: item.policy,
                isBusy: appState.isBusyAction
            ) { updated in
                Task {
                    await appState.saveAccessPolicy(
                        agentId: updated.agentId,
                        displayName: updated.displayName,
                        allowedDomains: updated.allowedDomains,
                        allowReceipts: updated.allowReceipts,
                        allowWrites: updated.allowWrites,
                        maxLookbackDays: updated.maxLookbackDays,
                        knockPolicy: updated.knockPolicy,
                        status: updated.status
                    )
                    editingPolicyItem = nil
                }
            } onCancel: {
                editingPolicyItem = nil
            }
        }
        .sheet(item: $issuedTokenItem) { item in
            ScopedTokenRevealSheet(payload: item.payload) {
                issuedTokenItem = nil
            }
        }
        .alert("Revoke Agent Access? (Step 1 of 2)", isPresented: $showRevokeStepOne) {
            Button("Cancel", role: .cancel) {
                pendingRevokePolicy = nil
            }
            Button("Continue...", role: .destructive) {
                showRevokeStepTwo = true
            }
        } message: {
            Text(
                "Revoking '\(pendingRevokePolicy?.displayName ?? "this agent")' will immediately invalidate its scoped MCP token and block future access until re-enabled."
            )
        }
        .alert("Confirm Permanent Token Revocation (Step 2 of 2)", isPresented: $showRevokeStepTwo) {
            Button("Cancel", role: .cancel) {
                pendingRevokePolicy = nil
            }
            Button("Revoke Agent", role: .destructive) {
                let targetId = pendingRevokePolicy?.agentId
                pendingRevokePolicy = nil
                guard let targetId else { return }
                Task {
                    await appState.revokeAccessPolicy(agentId: targetId)
                }
            }
        } message: {
            Text(
                "This clears the stored token hash and marks '\(pendingRevokePolicy?.displayName ?? "this agent")' as revoked. Existing MCP sessions using this token will be rejected immediately."
            )
        }
    }

    private func tabTitle(for tab: AgentsTab) -> String {
        switch tab {
        case .connectedAgents:
            return tab.rawValue
        case .accessPolicies:
            if !appState.pendingKnocks.isEmpty {
                return "\(tab.rawValue) (\(appState.pendingKnocks.count))"
            }
            return tab.rawValue
        case .auditLog:
            return tab.rawValue
        }
    }

    // MARK: - Tab 1: Connected Agents

    @ViewBuilder
    private var connectedAgentsTab: some View {
        if !appState.pendingKnocks.isEmpty {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title3)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        "\(appState.pendingKnocks.count) agent knock request\(appState.pendingKnocks.count == 1 ? "" : "s") waiting for approval"
                    )
                    .font(.subheadline.weight(.semibold))
                    Text("A connected agent requested out-of-scope personal context. Review and approve or deny before it expires.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Review Knocks") {
                    selectedTab = .accessPolicies
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                    .fill(Color.orange.opacity(0.10))
            )
            .overlay(
                RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                    .strokeBorder(Color.orange.opacity(0.45), lineWidth: 1)
            )
        }

        if let payload = appState.mcpClients {
            agentFirstCLICard
            clientsGrid(clients: payload.clients)
            genericConfigCard(json: payload.genericConfigJson)
        } else {
            agentFirstCLICard
            SurfaceCard {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Scanning installed local MCP clients...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 8)
            }
        }
    }

    // MARK: - Wave 3: Agent-First CLI (Claude Code / Cursor / Raycast)

    private static let fallbackClaudeMdSnippet = """
    ## Lavania Local Personal Memory
    Before asking the user to repeat recent work context, query their local Lavania memory:
    - Search: `lavania query "<keywords>" --since 24h --json`
    - Timeline: `lavania timeline --since 4h --json`
    - Verify receipt: `lavania evidence <evidence_id> --json`
    """

    private static let fallbackCursorRulesSnippet = """
    When you need local work history, decisions, or recent screen/calendar/audio context, run:
    - `lavania query "<keywords>" --since 24h --json`
    - `lavania timeline --since 4h --json`
    Use `LAVANIA_AGENT_TOKEN` if a scoped agent policy token is configured.
    """

    private static let fallbackRaycastScript = """
    #!/bin/bash
    # Required parameters:
    # @raycast.schemaVersion 1
    # @raycast.title Ask Lavania Local Memory
    # @raycast.mode fullOutput
    # @raycast.packageName Lavania
    # @raycast.argument1 { "type": "text", "placeholder": "Search local memory" }
    "$HOME/.local/bin/lavania" query "$1" --since 7d --limit 8
    """

    private var agentFirstCLICard: some View {
        let shimInstalled = appState.lastShimResult?.installed ?? appState.onboardingState?.shimInstalled ?? false
        let shimPath = appState.lastShimResult?.shimPath ?? "~/.local/bin/lavania"

        return SurfaceCard(
            title: "Agent-First CLI (Claude Code / Cursor / Raycast)",
            subtitle: "Zero-friction local CLI enforcing Lavania scoped policies and audit logs for terminal coding agents",
            systemImage: "terminal.fill"
        ) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: shimInstalled ? "Shim Installed" : "Not Installed",
                    level: shimInstalled ? .active : .neutral,
                    systemImage: shimInstalled ? "checkmark.circle.fill" : "terminal"
                )

                Button {
                    Task {
                        _ = await appState.installAgentCliShim()
                    }
                } label: {
                    Label(
                        shimInstalled ? "Reinstall ~/.local/bin/lavania Shim" : "Install ~/.local/bin/lavania Shim",
                        systemImage: "arrow.down.circle.fill"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        } content: {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text("Shim Path:")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(shimPath)
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                    Spacer()
                    PillTag(text: "lv_agt_* Scoped Policies Enforced", systemImage: "lock.shield", tint: .green)
                }

                Text("Example: `lavania query \"architecture decision\" --since 24h --json` · `lavania timeline --since 4h --json`")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(LavaniaTheme.codeSurface)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                    )

                HStack(spacing: 8) {
                    Button {
                        let snippet = appState.lastShimResult?.claudeMdSnippet ?? Self.fallbackClaudeMdSnippet
                        LavaniaTheme.copyToPasteboard(snippet)
                        copiedClaudeRules = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedClaudeRules = false
                        }
                    } label: {
                        Label(
                            copiedClaudeRules ? "Copied CLAUDE.md Rules" : "Copy CLAUDE.md Rules",
                            systemImage: copiedClaudeRules ? "checkmark" : "doc.on.doc"
                        )
                    }
                    .buttonStyle(.bordered)

                    Button {
                        let snippet = appState.lastShimResult?.cursorRulesSnippet ?? Self.fallbackCursorRulesSnippet
                        LavaniaTheme.copyToPasteboard(snippet)
                        copiedCursorRules = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedCursorRules = false
                        }
                    } label: {
                        Label(
                            copiedCursorRules ? "Copied Cursor Rules" : "Copy Cursor Rules",
                            systemImage: copiedCursorRules ? "checkmark" : "doc.on.doc"
                        )
                    }
                    .buttonStyle(.bordered)

                    Button {
                        let script = appState.lastShimResult?.raycastScript ?? Self.fallbackRaycastScript
                        LavaniaTheme.copyToPasteboard(script)
                        copiedRaycastScript = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedRaycastScript = false
                        }
                    } label: {
                        Label(
                            copiedRaycastScript ? "Copied Raycast Script" : "Copy Raycast Script",
                            systemImage: copiedRaycastScript ? "checkmark" : "bolt.horizontal.circle"
                        )
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
            }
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

    // MARK: - Tab 2: Access Policies & Knocks

    private var accessPoliciesAndKnocksTab: some View {
        VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
            liveKnocksQueueCard
            agentPoliciesCard
        }
    }

    private var liveKnocksQueueCard: some View {
        SurfaceCard(
            title: "Live Pending Knocks",
            subtitle: "Out-of-scope agent queries pause here and in the Menu Bar until you approve or deny (fail-closed on timeout)",
            systemImage: "bell.badge.fill"
        ) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: appState.pendingKnocks.isEmpty
                        ? "Queue Clear"
                        : "\(appState.pendingKnocks.count) Pending",
                    level: appState.pendingKnocks.isEmpty ? .active : .warning,
                    systemImage: appState.pendingKnocks.isEmpty ? "checkmark.shield" : "exclamationmark.shield.fill"
                )

                Button {
                    Task {
                        await appState.triggerDemoKnock(agentId: "cursor-agent", domain: "health")
                    }
                } label: {
                    Label("Simulate Knock", systemImage: "hand.raised.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
                .help("Trigger a synthetic knock request to preview the live Menu Bar and Desktop approval workflow")
            }
        } content: {
            VStack(alignment: .leading, spacing: 12) {
                if appState.pendingKnocks.isEmpty {
                    HStack(spacing: 10) {
                        Image(systemName: "shield.checkered")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                        Text("No agents are currently knocking. Click Simulate Knock above to test live 1-click approvals in this view and in your macOS Menu Bar.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, 6)
                } else {
                    VStack(spacing: 10) {
                        ForEach(appState.pendingKnocks, id: \.id) { knock in
                            pendingKnockRow(knock)
                        }
                    }
                }

                if !appState.recentKnocks.isEmpty {
                    Divider()
                        .padding(.top, 4)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Recent Knock Decisions")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.secondary)

                        ForEach(Array(appState.recentKnocks.prefix(5)), id: \.id) { knock in
                            HStack(spacing: 10) {
                                Text(knock.agentName.isEmpty ? knock.agentId : knock.agentName)
                                    .font(.caption.weight(.semibold))
                                PillTag(
                                    text: domainDisplayName(knock.requestedDomain),
                                    tint: .secondary
                                )
                                Text(knock.toolName)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Spacer(minLength: 8)
                                decisionBadge(knock.status)
                                if let decidedAt = knock.decidedAt, !decidedAt.isEmpty {
                                    Text(decidedAt)
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(LavaniaTheme.subtleSurface)
                            )
                        }
                    }
                }
            }
        }
    }

    private func pendingKnockRow(_ knock: KnockRequest) -> some View {
        let remainingSecs = Int(max(0, knock.remainingSeconds.rounded()))
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.orange)

                Text(knock.agentName.isEmpty ? knock.agentId : knock.agentName)
                    .font(.headline)
                    .foregroundStyle(.primary)

                Text("(\(knock.agentId))")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)

                PillTag(
                    text: "Domain: \(domainDisplayName(knock.requestedDomain))",
                    systemImage: "lock.open",
                    tint: .orange
                )

                PillTag(
                    text: knock.toolName,
                    systemImage: "wrench",
                    tint: .accentColor
                )

                Spacer(minLength: 8)

                PillTag(
                    text: "\(remainingSecs)s left",
                    systemImage: "timer",
                    tint: remainingSecs <= 15 ? .red : .orange
                )
            }

            if !knock.queryPreview.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(knock.queryPreview)
                    .font(.system(.subheadline, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(LavaniaTheme.codeSurface)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.orange.opacity(0.30), lineWidth: 1)
                    )
            }

            HStack(spacing: 8) {
                Button {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "approved_once")
                    }
                } label: {
                    Label("Allow Once", systemImage: "checkmark.circle")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)

                Button {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "approved_domain")
                    }
                } label: {
                    Label("Allow Domain", systemImage: "checkmark.shield")
                }
                .buttonStyle(.bordered)
                .tint(.green)
                .disabled(appState.isBusyAction)

                Button(role: .destructive) {
                    Task {
                        await appState.decideKnock(knockId: knock.id, decision: "denied")
                    }
                } label: {
                    Label("Deny", systemImage: "xmark.shield")
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .disabled(appState.isBusyAction)

                Spacer()

                Text("Created \(knock.createdAt)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.orange.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.55), lineWidth: 1.25)
        )
    }

    private var agentPoliciesCard: some View {
        SurfaceCard(
            title: "Visitor Agent Access Policies",
            subtitle: "Configure per-agent domain scopes, lookback windows, receipt permissions, and revocable lv_agt_* tokens",
            systemImage: "person.badge.key.fill"
        ) {
            PillTag(
                text: "\(appState.accessPolicies.count) Agent\(appState.accessPolicies.count == 1 ? "" : "s")",
                systemImage: "checklist",
                tint: .accentColor
            )
        } content: {
            if appState.accessPolicies.isEmpty {
                Text("No visitor agent policies have been loaded yet. Click Refresh to sync policies from the local daemon.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 12) {
                    ForEach(appState.accessPolicies, id: \.agentId) { policy in
                        agentPolicyRow(policy)
                    }
                }
            }
        }
    }

    private func agentPolicyRow(_ policy: AgentAccessPolicy) -> some View {
        let isRevoked = policy.status.lowercased() == "revoked"
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: iconName(for: policy.agentId))
                    .font(.title3.weight(.medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(policy.displayName.isEmpty ? policy.agentId : policy.displayName)
                            .font(.headline)
                            .foregroundStyle(.primary)

                        Text(policy.agentId)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }

                    if let lastUsed = policy.lastUsedAt, !lastUsed.isEmpty {
                        Text("Last used: \(lastUsed)")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Not used with a scoped token yet")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer(minLength: 8)

                policyStatusBadge(policy.status)
            }

            HStack(spacing: 6) {
                PillTag(
                    text: policy.hasToken ? "Scoped Token Active" : "No Scoped Token",
                    systemImage: policy.hasToken ? "key.fill" : "key.slash",
                    tint: policy.hasToken ? .green : .secondary
                )

                PillTag(
                    text: lookbackDisplayName(policy.maxLookbackDays),
                    systemImage: "calendar.badge.clock",
                    tint: .accentColor
                )

                PillTag(
                    text: knockPolicyDisplayName(policy.knockPolicy),
                    systemImage: "bell.badge",
                    tint: knockPolicyTint(policy.knockPolicy)
                )

                if policy.allowReceipts {
                    PillTag(text: "Receipts", systemImage: "quote.opening", tint: .blue)
                }

                if policy.allowWrites {
                    PillTag(text: "Writes", systemImage: "square.and.pencil", tint: .orange)
                }
            }

            HStack(spacing: 6) {
                Text("Allowed Domains:")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                if policy.allowedDomains.isEmpty {
                    Text("None (all domains require knock or deny)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(policy.allowedDomains, id: \.self) { domain in
                                PillTag(
                                    text: domainDisplayName(domain),
                                    tint: .green
                                )
                            }
                        }
                    }
                }
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    editingPolicyItem = PolicyEditItem(policy: policy)
                } label: {
                    Label("Edit Policy", systemImage: "slider.horizontal.3")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isBusyAction)

                Button {
                    Task {
                        if let issued = await appState.issueScopedToken(agentId: policy.agentId) {
                            issuedTokenItem = IssuedTokenSheetItem(payload: issued)
                        }
                    }
                } label: {
                    Label(
                        policy.hasToken ? "Rotate Scoped Token" : "Issue Scoped Token",
                        systemImage: "key.badge.plus"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)

                Spacer()

                Button(role: .destructive) {
                    pendingRevokePolicy = policy
                    showRevokeStepOne = true
                } label: {
                    Label("Revoke", systemImage: "hand.raised.slash.fill")
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .disabled(appState.isBusyAction || (isRevoked && !policy.hasToken))
            }
        }
        .padding(14)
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

    // MARK: - Tab 3: Audit Log

    private var auditLogTab: some View {
        SurfaceCard(
            title: "Agent Access Audit Log",
            subtitle: "Chronological local trail of every MCP tool authorization check and knock decision",
            systemImage: "list.bullet.rectangle.portrait"
        ) {
            HStack(spacing: 8) {
                PillTag(
                    text: "\(appState.accessAudit.count) Entries",
                    systemImage: "clock.arrow.circlepath",
                    tint: .secondary
                )

                Button {
                    Task {
                        await appState.loadAccessControl()
                    }
                } label: {
                    Label("Reload Log", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isLoading || appState.isBusyAction)
            }
        } content: {
            if appState.accessAudit.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.system(size: 30, weight: .light))
                        .foregroundStyle(.secondary)
                    Text("No Access Audit Entries Yet")
                        .font(.subheadline.weight(.semibold))
                    Text("When scoped visitor agents invoke Lavania MCP tools or trigger live knocks, every decision is recorded locally here.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 440)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 24)
            } else {
                VStack(spacing: 0) {
                    auditHeaderRow
                    Divider()

                    LazyVStack(spacing: 0) {
                        ForEach(appState.accessAudit, id: \.id) { entry in
                            auditEntryRow(entry)
                            Divider()
                        }
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(LavaniaTheme.subtleSurface)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                )
            }
        }
    }

    private var auditHeaderRow: some View {
        HStack(spacing: 12) {
            Text("Timestamp")
                .frame(width: 150, alignment: .leading)
            Text("Agent")
                .frame(width: 115, alignment: .leading)
            Text("Tool")
                .frame(width: 130, alignment: .leading)
            Text("Domain")
                .frame(width: 100, alignment: .leading)
            Text("Decision")
                .frame(width: 155, alignment: .leading)
            Text("Detail")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.caption.weight(.semibold))
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func auditEntryRow(_ entry: AccessAuditEntry) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(entry.timestamp)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .frame(width: 150, alignment: .leading)

            Text(entry.agentId)
                .font(.caption.weight(.semibold).monospaced())
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: 115, alignment: .leading)

            Text(entry.toolName)
                .font(.caption.monospaced())
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: 130, alignment: .leading)

            PillTag(
                text: domainDisplayName(entry.domain),
                tint: .secondary
            )
            .frame(width: 100, alignment: .leading)

            decisionBadge(entry.decision)
                .frame(width: 155, alignment: .leading)

            VStack(alignment: .leading, spacing: 2) {
                Text(nonEmpty(entry.detail) ?? "—")
                    .font(.caption)
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                if let knockId = nonEmpty(entry.knockId) {
                    Text("Knock ID: \(knockId)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }

    // MARK: - Formatting & Badges

    private func policyStatusBadge(_ status: String) -> some View {
        switch status.lowercased() {
        case "active":
            return StatusBadge(text: "Active", level: .active)
        case "paused":
            return StatusBadge(text: "Paused", level: .warning)
        case "revoked":
            return StatusBadge(text: "Revoked", level: .offline)
        default:
            return StatusBadge(text: status.capitalized, level: .neutral)
        }
    }

    private func decisionBadge(_ decision: String) -> some View {
        let normalized = decision.lowercased()
        switch normalized {
        case "allowed":
            return PillTag(text: "Allowed", systemImage: "checkmark.circle.fill", tint: .green)
        case "denied":
            return PillTag(text: "Denied", systemImage: "xmark.circle.fill", tint: .red)
        case "knock_denied":
            return PillTag(text: "Knock Denied", systemImage: "xmark.shield.fill", tint: .red)
        case "knock_expired", "expired":
            return PillTag(text: "Knock Expired", systemImage: "timer", tint: .red)
        case "knock_approved_once", "approved_once":
            return PillTag(text: "Approved Once", systemImage: "checkmark.shield.fill", tint: .orange)
        case "knock_approved_domain", "approved_domain":
            return PillTag(text: "Domain Approved", systemImage: "checkmark.seal.fill", tint: .blue)
        case "pending":
            return PillTag(text: "Pending", systemImage: "clock.fill", tint: .orange)
        default:
            return PillTag(
                text: normalized.replacingOccurrences(of: "_", with: " ").capitalized,
                tint: .secondary
            )
        }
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

    private func lookbackDisplayName(_ days: Int?) -> String {
        guard let days else {
            return "Unlimited Lookback"
        }
        return "\(days)d Lookback"
    }

    private func knockPolicyDisplayName(_ policy: String) -> String {
        switch policy.lowercased() {
        case "knock":
            return "Ask on Knock"
        case "auto_deny":
            return "Auto Deny"
        case "auto_allow":
            return "Auto Allow"
        default:
            return policy.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    private func knockPolicyTint(_ policy: String) -> Color {
        switch policy.lowercased() {
        case "knock":
            return .orange
        case "auto_deny":
            return .red
        case "auto_allow":
            return .green
        default:
            return .secondary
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

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

// MARK: - Policy Editor Sheet

private struct PolicyDraftValues: Sendable {
    let agentId: String
    let displayName: String
    let allowedDomains: [String]
    let allowReceipts: Bool
    let allowWrites: Bool
    let maxLookbackDays: Int?
    let knockPolicy: String
    let status: String
}

private struct AgentPolicyEditorSheet: View {
    let policy: AgentAccessPolicy
    let isBusy: Bool
    let onSave: (PolicyDraftValues) -> Void
    let onCancel: () -> Void

    @State private var displayName: String
    @State private var selectedDomains: Set<String>
    @State private var allowReceipts: Bool
    @State private var allowWrites: Bool
    @State private var lookbackChoice: LookbackChoice
    @State private var knockPolicy: String
    @State private var status: String

    private static let domainCatalog: [(id: String, label: String, description: String)] = [
        ("work", "Work", "Coding, docs, meetings, and work context"),
        ("personal", "Personal", "Personal notes, browsing, and life context"),
        ("calendar", "Calendar", "Synced local Apple Calendar schedule"),
        ("health", "Health", "On-device Apple Health sleep and wellness metrics"),
        ("playbooks", "Playbooks", "Observed workflows and shareable SOPs"),
        ("raw_captures", "Raw Captures", "Recent window captures and live screen context"),
    ]

    private enum LookbackChoice: String, CaseIterable, Identifiable {
        case unlimited = "Unlimited"
        case days7 = "7d"
        case days30 = "30d"
        case days90 = "90d"

        var id: String { rawValue }

        var daysValue: Int? {
            switch self {
            case .unlimited:
                return nil
            case .days7:
                return 7
            case .days30:
                return 30
            case .days90:
                return 90
            }
        }

        static func from(days: Int?) -> LookbackChoice {
            guard let days else { return .unlimited }
            if days <= 7 { return .days7 }
            if days <= 30 { return .days30 }
            return .days90
        }
    }

    init(
        policy: AgentAccessPolicy,
        isBusy: Bool,
        onSave: @escaping (PolicyDraftValues) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.policy = policy
        self.isBusy = isBusy
        self.onSave = onSave
        self.onCancel = onCancel
        _displayName = State(initialValue: policy.displayName)
        _selectedDomains = State(initialValue: Set(policy.allowedDomains.map { $0.lowercased() }))
        _allowReceipts = State(initialValue: policy.allowReceipts)
        _allowWrites = State(initialValue: policy.allowWrites)
        _lookbackChoice = State(initialValue: LookbackChoice.from(days: policy.maxLookbackDays))
        _knockPolicy = State(initialValue: policy.knockPolicy)
        _status = State(initialValue: policy.status)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Edit Agent Access Policy")
                        .font(.title2.weight(.semibold))
                    Text("Agent ID: \(policy.agentId)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    onCancel()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Display Name")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextField("Agent display name", text: $displayName)
                            .textFieldStyle(.roundedBorder)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Allowed Context Domains")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        LazyVGrid(
                            columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                            spacing: 10
                        ) {
                            ForEach(Self.domainCatalog, id: \.id) { domain in
                                Toggle(isOn: domainBinding(for: domain.id)) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(domain.label)
                                            .font(.subheadline.weight(.medium))
                                        Text(domain.description)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(2)
                                    }
                                }
                                .toggleStyle(.switch)
                                .padding(10)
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
                        }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Capabilities")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        HStack(spacing: 12) {
                            Toggle(isOn: $allowReceipts) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Allow Receipts")
                                        .font(.subheadline.weight(.medium))
                                    Text("Resolve exact quotes and evidence records")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(LavaniaTheme.subtleSurface)
                            )

                            Toggle(isOn: $allowWrites) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Allow Writes")
                                        .font(.subheadline.weight(.medium))
                                    Text("Permit remember and correct_memory tools")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(LavaniaTheme.subtleSurface)
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Maximum Temporal Lookback")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Picker("Lookback Window", selection: $lookbackChoice) {
                            ForEach(LookbackChoice.allCases) { option in
                                Text(option.rawValue).tag(option)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Out-of-Scope Knock Policy")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Picker("Knock Policy", selection: $knockPolicy) {
                            Text("Ask on Knock").tag("knock")
                            Text("Auto Deny").tag("auto_deny")
                            Text("Auto Allow").tag("auto_allow")
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Policy Status")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Picker("Status", selection: $status) {
                            Text("Active").tag("active")
                            Text("Paused").tag("paused")
                            Text("Revoked").tag("revoked")
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }
                }
                .padding(.vertical, 2)
            }

            Divider()

            HStack {
                Spacer()
                Button("Cancel") {
                    onCancel()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)

                Button {
                    let orderedDomains = Self.domainCatalog
                        .map(\.id)
                        .filter { selectedDomains.contains($0) }
                    let cleanedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
                    onSave(
                        PolicyDraftValues(
                            agentId: policy.agentId,
                            displayName: cleanedName.isEmpty ? policy.agentId : cleanedName,
                            allowedDomains: orderedDomains,
                            allowReceipts: allowReceipts,
                            allowWrites: allowWrites,
                            maxLookbackDays: lookbackChoice.daysValue,
                            knockPolicy: knockPolicy,
                            status: status
                        )
                    )
                } label: {
                    Label("Save Policy", systemImage: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .disabled(isBusy)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 590)
    }

    private func domainBinding(for domainId: String) -> Binding<Bool> {
        Binding(
            get: { selectedDomains.contains(domainId) },
            set: { enabled in
                if enabled {
                    selectedDomains.insert(domainId)
                } else {
                    selectedDomains.remove(domainId)
                }
            }
        )
    }
}

// MARK: - One-Time Scoped Token Sheet

private struct ScopedTokenRevealSheet: View {
    let payload: AgentTokenIssuePayload
    let onDismiss: () -> Void

    @State private var copiedToken = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "key.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Scoped Visitor Token Issued")
                        .font(.title3.weight(.semibold))
                    Text("\(payload.policy.displayName) (\(payload.agentId))")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text(
                    payload.warning.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? "Store this token now. It will not be shown again. Lavania stores only its SHA-256 hash."
                        : payload.warning
                )
                .font(.subheadline)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color.orange.opacity(0.12))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.orange.opacity(0.45), lineWidth: 1)
            )

            VStack(alignment: .leading, spacing: 6) {
                Text("Scoped Bearer Token (Shown Once)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                Text(payload.token)
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(LavaniaTheme.codeSurface)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                    )
            }

            Text("Pass this token as an Authorization: Bearer header for HTTP MCP connections. Scoped visitor tokens are automatically blocked from /desktop/* management routes.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Divider()

            HStack {
                Button {
                    LavaniaTheme.copyToPasteboard(payload.token)
                    copiedToken = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedToken = false
                    }
                } label: {
                    Label(
                        copiedToken ? "Copied Token" : "Copy Token",
                        systemImage: copiedToken ? "checkmark" : "doc.on.doc"
                    )
                }
                .buttonStyle(.borderedProminent)

                Spacer()

                Button("Done") {
                    onDismiss()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}
