import LavaniaAppCore
import SwiftUI

struct PrivacyFirewallView: View {
    @Bindable var appState: AppState
    @State private var sandboxInput: String = ""
    @State private var showPurgeStepOne = false
    @State private var showPurgeStepTwo = false

    private let layerColumns = [
        GridItem(.adaptive(minimum: 200, maximum: 320), spacing: 14)
    ]

    private static let syntheticSandboxSample =
        "Met Alex Rivera (alice@example.com) regarding Project Orion. Local repo: /Users/alice/projects/orion. Synthetic key: sk-test-sandbox-demo-0001."

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Privacy Firewall",
                    subtitle: "3-Layer Zero-Leak Outbound Boundary (L0 Regex · L1 Local LFM · L2 Reversible Vault)"
                ) {
                    if let privacy = appState.overview?.privacy, appState.daemonReachable {
                        StatusBadge(
                            text: privacy.failClosed ? "Fail-Closed Active" : "Fail-Open Warning",
                            level: privacy.failClosed ? .active : .offline,
                            systemImage: privacy.failClosed ? "lock.shield.fill" : "exclamationmark.shield.fill"
                        )
                    }
                }

                if let privacy = appState.overview?.privacy, appState.daemonReachable {
                    layerStatusGrid(privacy: privacy)
                    vaultSummaryCard(privacy: privacy)
                    sandboxCard
                } else {
                    OfflineDaemonCard(
                        title: "Privacy Firewall Telemetry Unavailable",
                        message: "Start the local Lavania daemon to inspect L0/L1/L2 enforcement status, review vault counts, or run dry-run firewall tests.",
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
        .alert("Purge Pseudonym Vault? (Step 1 of 2)", isPresented: $showPurgeStepOne) {
            Button("Cancel", role: .cancel) {}
            Button("Continue...", role: .destructive) {
                showPurgeStepTwo = true
            }
        } message: {
            Text("This will permanently erase all stored pseudonym mappings and rotate your Keychain encryption and HMAC keys. Existing cloud-safe tokens will no longer rehydrate to prior entities.")
        }
        .alert("Confirm Permanent Vault Purge (Step 2 of 2)", isPresented: $showPurgeStepTwo) {
            Button("Cancel", role: .cancel) {}
            Button("Purge & Rotate Keys", role: .destructive) {
                Task {
                    await appState.purgeVault()
                }
            }
        } message: {
            Text("This action cannot be undone. Are you sure you want to wipe the durable pseudonym vault and rotate keys now?")
        }
    }

    private func layerStatusGrid(privacy: PrivacyStatusPayload) -> some View {
        LazyVGrid(columns: layerColumns, spacing: 14) {
            MetricTile(
                title: "L0 Deterministic Scrub",
                value: privacy.l0Enabled ? "Enabled" : "Disabled",
                detail: "Irreversible [SECRET_REDACTED] masking for keys, tokens, and paths",
                systemImage: "eye.slash",
                statusLevel: privacy.l0Enabled ? .active : .offline
            )

            MetricTile(
                title: "L1 Local LFM PII",
                value: privacy.l1Enabled ? "Enabled" : "Disabled",
                detail: "Temperature 0.0 exact-span extraction via isolated local sidecar",
                systemImage: "cpu.fill",
                statusLevel: privacy.l1Enabled ? .active : .warning
            )

            MetricTile(
                title: "L2 Pseudonym Vault",
                value: privacy.l2Enabled ? "Enabled" : "Disabled",
                detail: "Keychain backend: \(privacy.keychainBackend)",
                systemImage: "key.fill",
                statusLevel: privacy.l2Enabled ? .active : .warning
            )

            MetricTile(
                title: "Outbound Policy",
                value: privacy.failClosed ? "Fail-Closed" : "Permissive",
                detail: privacy.rehydrateHighSensitivity
                    ? "High-sensitivity rehydration allowed"
                    : "High-sensitivity entities stay masked",
                systemImage: "shield.lefthalf.filled",
                statusLevel: privacy.failClosed ? .active : .offline
            )
        }
    }

    private func vaultSummaryCard(privacy: PrivacyStatusPayload) -> some View {
        SurfaceCard(
            title: "Reversible Pseudonym Vault",
            subtitle: "Durable encrypted mapping counts (raw secrets are never stored in the vault)",
            systemImage: "externaldrive.badge.checkmark"
        ) {
            Button(role: .destructive) {
                showPurgeStepOne = true
            } label: {
                Label("Purge & Rotate Vault Keys", systemImage: "trash")
            }
            .buttonStyle(.bordered)
            .tint(.red)
            .disabled(appState.isBusyAction)
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Total Vault Entries")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("\(privacy.vaultTotalEntries)")
                            .font(.title.weight(.bold).monospacedDigit())
                    }
                    Divider()
                        .frame(height: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Keychain Backend")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(privacy.keychainBackend)
                            .font(.subheadline.weight(.medium).monospaced())
                    }
                    Spacer()
                }

                HStack(alignment: .top, spacing: 20) {
                    breakdownColumn(title: "By Category", counts: privacy.countsByCategory)
                    Divider()
                    breakdownColumn(title: "By Sensitivity", counts: privacy.countsBySensitivity)
                }
            }
        }
    }

    private func breakdownColumn(title: String, counts: [String: Int]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            if counts.isEmpty {
                Text("No entries recorded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                let sortedEntries = counts.sorted { lhs, rhs in
                    if lhs.value == rhs.value {
                        return lhs.key < rhs.key
                    }
                    return lhs.value > rhs.value
                }
                ForEach(sortedEntries, id: \.key) { key, count in
                    KeyValueRow(label: key, value: "\(count)")
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var sandboxCard: some View {
        SurfaceCard(
            title: "Privacy Firewall Sandbox",
            subtitle: "Dry-runs execute inside an isolated ephemeral vault and never modify your durable pseudonym vault",
            systemImage: "testtube.2"
        ) {
            PillTag(text: "Ephemeral Vault Only", systemImage: "checkmark.shield", tint: .green)
        } content: {
            VStack(alignment: .leading, spacing: 12) {
                ZStack(alignment: .topLeading) {
                    TextEditor(text: $sandboxInput)
                        .font(.system(.body, design: .monospaced))
                        .frame(minHeight: 110, maxHeight: 160)
                        .padding(6)
                        .scrollContentBackground(.hidden)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(LavaniaTheme.codeSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                        )

                    if sandboxInput.isEmpty {
                        Text("Enter sample text to inspect L0 deterministic redaction, L1 local LFM span extraction, and L2 cloud-safe pseudonymization...")
                            .font(.subheadline)
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 12)
                            .allowsHitTesting(false)
                    }
                }

                HStack(spacing: 8) {
                    Button {
                        Task {
                            await appState.runPrivacyTest(text: sandboxInput)
                        }
                    } label: {
                        Label("Test Firewall", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(sandboxInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isBusyAction)

                    Button("Load Safe Example") {
                        sandboxInput = Self.syntheticSandboxSample
                    }
                    .buttonStyle(.bordered)

                    Button("Clear") {
                        sandboxInput = ""
                    }
                    .buttonStyle(.bordered)
                    .disabled(sandboxInput.isEmpty)

                    Spacer()
                }

                if let result = appState.privacyTestResult {
                    Divider()
                        .padding(.vertical, 4)
                    sandboxResultSection(result: result)
                }
            }
        }
    }

    private func sandboxResultSection(result: PrivacyTestPayload) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("L0 Masked")
                        .font(.subheadline.weight(.semibold))
                    PillTag(
                        text: "\(result.l0RedactionCount) redactions",
                        tint: result.l0RedactionCount > 0 ? .orange : .secondary
                    )
                    ForEach(Array(result.l0Categories.enumerated()), id: \.offset) { _, category in
                        PillTag(text: category, tint: .orange)
                    }
                }
                monospacedResultBox(result.l0MaskedText)
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("L1 Detected Spans")
                        .font(.subheadline.weight(.semibold))
                    PillTag(
                        text: "\(result.l1Spans.count) spans",
                        tint: result.l1Spans.isEmpty ? .secondary : .accentColor
                    )
                }

                if result.l1Spans.isEmpty {
                    Text("No PII spans detected by L1 on this input.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    VStack(spacing: 6) {
                        ForEach(Array(result.l1Spans.enumerated()), id: \.offset) { _, span in
                            HStack(spacing: 10) {
                                Text(span.textPreview)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer(minLength: 8)
                                PillTag(text: span.category, tint: .accentColor)
                                PillTag(
                                    text: span.sensitivity,
                                    tint: span.sensitivity.lowercased() == "high" ? .red : .orange
                                )
                                Text("[\(span.start)..<\(span.end)]")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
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

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("L2 Cloud-Safe Outbound Preview")
                        .font(.subheadline.weight(.semibold))
                    if result.ephemeralVaultOnly {
                        StatusBadge(text: "Ephemeral Vault Verified", level: .active)
                    }
                    Spacer()
                    Text("\(result.l2TokensAssigned.count) tokens assigned")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                monospacedResultBox(result.l2PseudonymizedText)

                if !result.l2TokensAssigned.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(Array(result.l2TokensAssigned.enumerated()), id: \.offset) { _, token in
                                PillTag(text: token, tint: .green)
                            }
                        }
                    }
                }
            }
        }
    }

    private func monospacedResultBox(_ text: String) -> some View {
        Text(text.isEmpty ? "(empty)" : text)
            .font(.system(.caption, design: .monospaced))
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
                    .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
            )
    }
}
