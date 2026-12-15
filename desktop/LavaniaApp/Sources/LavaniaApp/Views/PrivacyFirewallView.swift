import AppKit
import LavaniaAppCore
import SwiftUI
import UniformTypeIdentifiers

struct PrivacyFirewallView: View {
    @Bindable var appState: AppState
    @State private var sandboxInput: String = ""
    @State private var showPurgeStepOne = false
    @State private var showPurgeStepTwo = false

    @State private var showExportPassphraseSheet = false
    @State private var verifyRestoreSheetItem: VerifyRestoreBundleItem?
    @State private var lastRestoreResult: VaultRestoreResult?
    @State private var copiedExportSha256 = false

    @State private var newExcludedApp: String = ""
    @State private var newExcludedDomain: String = ""
    @State private var showPruneConfirmAlert = false

    private struct VerifyRestoreBundleItem: Identifiable {
        let id = UUID()
        let bundlePath: String
    }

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
                    captureGuardrailsAndStorageCard
                    vaultSummaryCard(privacy: privacy)
                    sandboxCard
                    portableVaultCard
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
        .task {
            if appState.daemonReachable {
                await appState.loadPrivacyGuard()
            }
        }
        .alert("Prune Old Raw Captures Now?", isPresented: $showPruneConfirmAlert) {
            Button("Cancel", role: .cancel) {}
            Button("Prune Now", role: .destructive) {
                Task {
                    _ = await appState.prunePrivacyStorage(dryRun: false)
                }
            }
        } message: {
            Text("Lavania will delete eligible raw screenshots, raw audio chunks, and raw capture buffers beyond your retention window or storage quota. HUMAN.md, distilled memory, index.db, config.toml, and local edge models are never deleted.")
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
        .sheet(isPresented: $showExportPassphraseSheet) {
            VaultExportPassphraseSheet(isBusy: appState.isBusyAction) { passphrase in
                showExportPassphraseSheet = false
                chooseSavePathAndExportEncryptedVault(passphrase: passphrase)
            } onCancel: {
                showExportPassphraseSheet = false
            }
        }
        .sheet(item: $verifyRestoreSheetItem) { item in
            VaultVerifyRestoreSheet(
                appState: appState,
                initialBundlePath: item.bundlePath,
                onRestored: { result in
                    lastRestoreResult = result
                },
                onClose: {
                    verifyRestoreSheetItem = nil
                }
            )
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

    // MARK: - Wave 3: Capture Guardrails & Local Storage

    private var captureGuardrailsAndStorageCard: some View {
        SurfaceCard(
            title: "Capture Guardrails & Local Storage",
            subtitle: "Privacy-by-default exclusions and automatic local disk quota pruning",
            systemImage: "shield.checkered"
        ) {
            HStack(spacing: 8) {
                if let guardState = appState.privacyGuard {
                    StatusBadge(
                        text: "\(guardState.skipStats.totalSkipped) Skipped",
                        level: .active,
                        systemImage: "eye.slash.fill"
                    )
                }
                Button {
                    Task { await appState.loadPrivacyGuard() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(appState.isBusyAction)
            }
        } content: {
            if let guardState = appState.privacyGuard {
                VStack(alignment: .leading, spacing: 16) {
                    guardrailTogglesSection(guardState: guardState)

                    Divider()

                    customExclusionsSection(guardState: guardState)

                    Divider()

                    skipStatsSection(stats: guardState.skipStats)

                    Divider()

                    storageBreakdownSection(guardState: guardState)

                    Divider()

                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "lock.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                        Text("Lavania never uploads raw captures to any cloud server. Use Portable Vault for your own encrypted backups.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading Capture Guardrails & Local Storage telemetry...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 6)
            }
        }
    }

    private func guardrailTogglesSection(guardState: PrivacyGuardStateDTO) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Automatic Capture Exclusions")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            guardrailToggleRow(
                title: "Exclude Private / Incognito Windows",
                detail: "Drops Safari Private, Chrome Incognito, Arc, Brave, Edge InPrivate, Firefox Private, and Tor windows before capture",
                badgeText: "\(guardState.presetCounts.privateBrowsingPatterns) patterns",
                isOn: guardState.excludePrivateBrowsing
            ) { newValue in
                saveGuardUpdate(guardState, excludePrivateBrowsing: newValue)
            }

            guardrailToggleRow(
                title: "Exclude Password Managers",
                detail: "Skips 1Password, Bitwarden, Apple Passwords, Keychain Access, KeePassXC, Dashlane, LastPass, and Enpass",
                badgeText: "\(guardState.presetCounts.passwordManagers) apps",
                isOn: guardState.excludePasswordManagers
            ) { newValue in
                saveGuardUpdate(guardState, excludePasswordManagers: newValue)
            }

            guardrailToggleRow(
                title: "Exclude Banking & Finance",
                detail: "Skips major banking, brokerage, payment, and crypto domains before screenshot, OCR, or buffer writes",
                badgeText: "\(guardState.presetCounts.bankingFinance) domains",
                isOn: guardState.excludeBankingFinance
            ) { newValue in
                saveGuardUpdate(guardState, excludeBankingFinance: newValue)
            }
        }
    }

    private func guardrailToggleRow(
        title: String,
        detail: String,
        badgeText: String,
        isOn: Bool,
        onToggle: @escaping (Bool) -> Void
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(title)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                    PillTag(text: badgeText, tint: isOn ? .green : .secondary)
                }
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            Toggle(
                title,
                isOn: Binding(
                    get: { isOn },
                    set: { onToggle($0) }
                )
            )
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(appState.isBusyAction)
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
    }

    private func customExclusionsSection(guardState: PrivacyGuardStateDTO) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Custom Blocklists")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            HStack(alignment: .top, spacing: 16) {
                customTagColumn(
                    title: "Excluded Apps",
                    placeholder: "App name or bundle ID (e.g. Signal)",
                    tags: guardState.excludedApps,
                    inputText: $newExcludedApp,
                    addLabel: "Add App",
                    onAdd: { value in
                        var updated = guardState.excludedApps
                        if !updated.contains(where: { $0.caseInsensitiveCompare(value) == .orderedSame }) {
                            updated.append(value)
                            saveGuardUpdate(guardState, excludedApps: updated)
                        }
                    },
                    onRemove: { value in
                        let updated = guardState.excludedApps.filter { $0 != value }
                        saveGuardUpdate(guardState, excludedApps: updated)
                    }
                )

                Divider()

                customTagColumn(
                    title: "Excluded Domains",
                    placeholder: "Domain pattern (e.g. mail.proton.me)",
                    tags: guardState.excludedDomains,
                    inputText: $newExcludedDomain,
                    addLabel: "Add Domain",
                    onAdd: { value in
                        var updated = guardState.excludedDomains
                        if !updated.contains(where: { $0.caseInsensitiveCompare(value) == .orderedSame }) {
                            updated.append(value)
                            saveGuardUpdate(guardState, excludedDomains: updated)
                        }
                    },
                    onRemove: { value in
                        let updated = guardState.excludedDomains.filter { $0 != value }
                        saveGuardUpdate(guardState, excludedDomains: updated)
                    }
                )
            }
        }
    }

    private func customTagColumn(
        title: String,
        placeholder: String,
        tags: [String],
        inputText: Binding<String>,
        addLabel: String,
        onAdd: @escaping (String) -> Void,
        onRemove: @escaping (String) -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            HStack(spacing: 6) {
                TextField(placeholder, text: inputText)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
                    .onSubmit {
                        let trimmed = inputText.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        inputText.wrappedValue = ""
                        onAdd(trimmed)
                    }

                Button(addLabel) {
                    let trimmed = inputText.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    inputText.wrappedValue = ""
                    onAdd(trimmed)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(
                    inputText.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || appState.isBusyAction
                )
            }

            if tags.isEmpty {
                Text("No custom entries added.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(tags, id: \.self) { tag in
                            HStack(spacing: 4) {
                                Text(tag)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                Button {
                                    onRemove(tag)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .disabled(appState.isBusyAction)
                                .help("Remove \(tag)")
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(LavaniaTheme.subtleSurface)
                            )
                            .overlay(
                                Capsule(style: .continuous)
                                    .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                            )
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func skipStatsSection(stats: PrivacyGuardSkipStatsDTO) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Live Skipped Captures")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                PillTag(
                    text: "Total Skipped: \(stats.totalSkipped)",
                    systemImage: "shield.slash",
                    tint: .accentColor
                )
                PillTag(
                    text: "Private Windows: \(stats.skippedPrivateBrowsing)",
                    systemImage: "eye.slash",
                    tint: .green
                )
                PillTag(
                    text: "Category Presets: \(stats.skippedCategory)",
                    systemImage: "lock.fill",
                    tint: .blue
                )
                PillTag(
                    text: "Custom Rules: \(stats.skippedCustom)",
                    systemImage: "hand.raised",
                    tint: .orange
                )
                Spacer()
            }
        }
    }

    private func storageBreakdownSection(guardState: PrivacyGuardStateDTO) -> some View {
        let storage = guardState.storage
        let quota = max(1, storage.quotaBytes)
        let clampedPct = min(100.0, max(0.0, storage.utilizationPct))
        let storageOptions = uniqueStorageOptions(including: guardState.maxStorageGb)
        let retentionOptions = uniqueRetentionOptions(including: guardState.retentionDays)

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text("Local Storage Quota & Retention")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(
                    "\(LavaniaTheme.formatBytes(storage.totalManagedBytes)) of \(LavaniaTheme.formatBytes(storage.quotaBytes)) (\(String(format: "%.1f%%", clampedPct)))"
                )
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(clampedPct > 85 ? .orange : .primary)
            }

            GeometryReader { geometry in
                let totalWidth = max(1, geometry.size.width)
                let segments: [(bytes: Int, color: Color)] = [
                    (storage.capturesBytes, .blue),
                    (storage.screenshotsBytes, .orange),
                    (storage.audioBytes, .purple),
                    (storage.indexDbBytes, .green),
                    (storage.memoryBytes, .teal)
                ]
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(LavaniaTheme.subtleSurface)
                    HStack(spacing: 1) {
                        ForEach(Array(segments.enumerated()), id: \.offset) { _, segment in
                            if segment.bytes > 0 {
                                let fraction = min(1.0, Double(segment.bytes) / Double(quota))
                                Rectangle()
                                    .fill(segment.color)
                                    .frame(width: max(3, totalWidth * fraction))
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                )
            }
            .frame(height: 12)

            HStack(spacing: 8) {
                PillTag(text: "Captures: \(LavaniaTheme.formatBytes(storage.capturesBytes))", tint: .blue)
                PillTag(text: "Screenshots: \(LavaniaTheme.formatBytes(storage.screenshotsBytes))", tint: .orange)
                PillTag(text: "Audio: \(LavaniaTheme.formatBytes(storage.audioBytes))", tint: .purple)
                PillTag(text: "Index DB: \(LavaniaTheme.formatBytes(storage.indexDbBytes))", tint: .green)
                PillTag(text: "Memory: \(LavaniaTheme.formatBytes(storage.memoryBytes))", tint: .teal)
                Spacer()
            }

            HStack(spacing: 8) {
                PillTag(
                    text: "Edge Models (Protected): \(LavaniaTheme.formatBytes(storage.modelsBytes))",
                    systemImage: "cpu",
                    tint: .secondary
                )
                Text("Downloaded edge models, HUMAN.md, distilled memory, and index.db are never removed by auto-prune.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
            }

            HStack(spacing: 14) {
                HStack(spacing: 6) {
                    Text("Max Storage")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Picker(
                        "Max Storage (GB)",
                        selection: Binding(
                            get: { guardState.maxStorageGb },
                            set: { saveGuardUpdate(guardState, maxStorageGb: $0) }
                        )
                    ) {
                        ForEach(storageOptions, id: \.self) { gb in
                            Text(LavaniaTheme.formatGigabytes(gb)).tag(gb)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 105)
                    .disabled(appState.isBusyAction)
                }

                HStack(spacing: 6) {
                    Text("Retention")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Picker(
                        "Retention (Days)",
                        selection: Binding(
                            get: { guardState.retentionDays },
                            set: { saveGuardUpdate(guardState, retentionDays: $0) }
                        )
                    ) {
                        ForEach(retentionOptions, id: \.self) { days in
                            Text("\(days) Days").tag(days)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 110)
                    .disabled(appState.isBusyAction)
                }

                Toggle(
                    "Auto-Prune",
                    isOn: Binding(
                        get: { guardState.autoPruneEnabled },
                        set: { saveGuardUpdate(guardState, autoPruneEnabled: $0) }
                    )
                )
                .toggleStyle(.switch)
                .font(.caption.weight(.medium))
                .disabled(appState.isBusyAction)

                Spacer()

                Button {
                    Task {
                        _ = await appState.prunePrivacyStorage(dryRun: true)
                    }
                } label: {
                    Label("Preview Prune", systemImage: "magnifyingglass")
                }
                .buttonStyle(.bordered)
                .disabled(appState.isBusyAction)

                Button {
                    showPruneConfirmAlert = true
                } label: {
                    Label("Prune Now", systemImage: "trash")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }

            if let pruneResult = appState.lastStoragePrune {
                HStack(spacing: 8) {
                    StatusBadge(
                        text: pruneResult.dryRun ? "Prune Preview" : "Prune Complete",
                        level: pruneResult.dryRun ? .neutral : .active
                    )
                    Text(
                        "\(pruneResult.deletedFiles) file(s) · \(LavaniaTheme.formatBytes(pruneResult.freedBytes)) \(pruneResult.dryRun ? "reclaimable" : "freed") · \(LavaniaTheme.formatBytes(pruneResult.remainingBytes)) remaining"
                    )
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(8)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(LavaniaTheme.subtleSurface)
                )
            }
        }
    }

    private func saveGuardUpdate(
        _ current: PrivacyGuardStateDTO,
        excludePrivateBrowsing: Bool? = nil,
        excludePasswordManagers: Bool? = nil,
        excludeBankingFinance: Bool? = nil,
        excludedApps: [String]? = nil,
        excludedDomains: [String]? = nil,
        maxStorageGb: Double? = nil,
        retentionDays: Int? = nil,
        autoPruneEnabled: Bool? = nil
    ) {
        Task {
            await appState.updatePrivacyGuard(
                excludePrivateBrowsing: excludePrivateBrowsing ?? current.excludePrivateBrowsing,
                excludePasswordManagers: excludePasswordManagers ?? current.excludePasswordManagers,
                excludeBankingFinance: excludeBankingFinance ?? current.excludeBankingFinance,
                excludedApps: excludedApps ?? current.excludedApps,
                excludedDomains: excludedDomains ?? current.excludedDomains,
                maxStorageGb: maxStorageGb ?? current.maxStorageGb,
                retentionDays: retentionDays ?? current.retentionDays,
                autoPruneEnabled: autoPruneEnabled ?? current.autoPruneEnabled
            )
        }
    }

    private func uniqueStorageOptions(including current: Double) -> [Double] {
        var values: [Double] = [1.0, 5.0, 10.0, 25.0, 50.0, 100.0]
        if !values.contains(where: { abs($0 - current) < 0.01 }) {
            values.append(current)
            values.sort()
        }
        return values
    }

    private func uniqueRetentionOptions(including current: Int) -> [Int] {
        var values: [Int] = [7, 14, 30, 90, 180, 365]
        if !values.contains(current) {
            values.append(current)
            values.sort()
        }
        return values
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

    // MARK: - Portable Vault (USB & Mac Migration)

    private var portableVaultCard: some View {
        SurfaceCard(
            title: "Portable Vault (USB & Mac Migration)",
            subtitle: "Export your entire personal model and passphrase-wrapped Keychain vault keys with zero vendor lock-in",
            systemImage: "externaldrive.fill.badge.timemachine"
        ) {
            PillTag(text: "Excludes env Secrets", systemImage: "lock.shield", tint: .green)
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                Text("Encrypted `.lavania-vault` bundles package HUMAN.md, config.toml, durable memory, an online SQLite snapshot of index.db, and passphrase-rewrapped Keychain pseudonym keys. Cloud API keys in `env` and raw screenshots are strictly excluded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 10) {
                    Button {
                        showExportPassphraseSheet = true
                    } label: {
                        Label("Export Encrypted Vault (.lavania-vault)", systemImage: "lock.doc.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBusyAction)

                    Button {
                        chooseFolderAndExportReadable()
                    } label: {
                        Label("Export Readable Folder", systemImage: "folder.badge.gearshape")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isBusyAction)

                    Button {
                        chooseBundleForVerifyOrRestore()
                    } label: {
                        Label("Verify / Restore Vault", systemImage: "checkmark.shield.fill")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isBusyAction)

                    Spacer()
                }

                if let exportResult = appState.lastVaultExport {
                    Divider()
                    vaultExportSummaryBox(exportResult)
                }

                if let folderResult = appState.lastFolderExport {
                    Divider()
                    folderExportSummaryBox(folderResult)
                }

                if let verifyResult = appState.lastVaultVerify {
                    Divider()
                    vaultVerifySummaryBox(verifyResult)
                }

                if let restoreResult = lastRestoreResult {
                    Divider()
                    vaultRestoreSummaryBox(restoreResult)
                }
            }
        }
    }

    private func vaultExportSummaryBox(_ result: VaultExportResult) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                StatusBadge(text: "Encrypted Vault Exported", level: .active, systemImage: "lock.fill")
                PillTag(text: "\(result.fileCount) files", tint: .accentColor)
                PillTag(text: LavaniaTheme.formatBytes(result.bytes), tint: .secondary)
                if result.includesVaultKeys {
                    PillTag(text: "Keychain Keys Included", systemImage: "key.fill", tint: .green)
                }
                Spacer()
                Button {
                    LavaniaTheme.revealInFinder(path: result.bundlePath)
                } label: {
                    Label("Reveal", systemImage: "folder")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            KeyValueRow(label: "Bundle Path", value: result.bundlePath, monospaced: true)

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("SHA-256")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 8)
                Text(result.sha256)
                    .font(.caption.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Button {
                    LavaniaTheme.copyToPasteboard(result.sha256)
                    copiedExportSha256 = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedExportSha256 = false
                    }
                } label: {
                    Image(systemName: copiedExportSha256 ? "checkmark" : "doc.on.doc")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Copy SHA-256 checksum")
            }

            if !result.excludedSecrets.isEmpty {
                HStack(spacing: 6) {
                    Text("Excluded Secrets:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ForEach(result.excludedSecrets, id: \.self) { item in
                        PillTag(text: item, tint: .orange)
                    }
                }
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func folderExportSummaryBox(_ result: ReadableFolderExportResult) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                StatusBadge(text: "Readable Folder Exported", level: .active, systemImage: "folder.fill")
                PillTag(text: "\(result.fileCount) files", tint: .accentColor)
                PillTag(text: "\(result.playbooksExported) playbooks", tint: .blue)
                PillTag(text: "\(result.redactionsApplied) redactions", tint: .orange)
                Spacer()
                Button {
                    LavaniaTheme.revealInFinder(path: result.destinationDir)
                } label: {
                    Label("Reveal", systemImage: "folder")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            KeyValueRow(label: "Destination Folder", value: result.destinationDir, monospaced: true)

            if !result.message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(result.message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func vaultVerifySummaryBox(_ result: VaultVerifyResult) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: result.valid ? "Vault Verified Valid" : "Vault Verification Failed",
                    level: result.valid ? .active : .offline,
                    systemImage: result.valid ? "checkmark.shield.fill" : "xmark.shield.fill"
                )
                PillTag(text: "\(result.fileCount) files", tint: .accentColor)
                PillTag(text: "Schema v\(result.schemaVersion)", tint: .secondary)
                PillTag(
                    text: result.includesVaultKeys ? "Vault Keys Included" : "No Vault Keys",
                    systemImage: "key.fill",
                    tint: result.includesVaultKeys ? .green : .orange
                )
                Spacer()
            }

            KeyValueRow(label: "Bundle Path", value: result.bundlePath, monospaced: true)
            KeyValueRow(label: "Lavania Version", value: result.lavaniaVersion)
            KeyValueRow(label: "Created At", value: result.createdAt)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func vaultRestoreSummaryBox(_ result: VaultRestoreResult) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: result.restored ? "Vault Restored" : "Restore Incomplete",
                    level: result.restored ? .active : .warning,
                    systemImage: "arrow.counterclockwise.circle.fill"
                )
                PillTag(text: "\(result.fileCount) files restored", tint: .accentColor)
                PillTag(
                    text: "\(result.pseudonymRowsVerified) vault rows verified",
                    systemImage: "checkmark.seal.fill",
                    tint: .green
                )
                if result.vaultKeysRestored {
                    PillTag(text: "Keychain Keys Re-imported", systemImage: "key.fill", tint: .green)
                }
                Spacer()
            }

            KeyValueRow(label: "Target Root", value: result.targetRoot, monospaced: true)
            if let backupPath = result.backupPath, !backupPath.isEmpty {
                KeyValueRow(label: "Safety Backup", value: backupPath, monospaced: true)
            }
            if !result.message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(result.message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - Portable Vault Panel Actions

    private func chooseSavePathAndExportEncryptedVault(passphrase: String) {
        let panel = NSSavePanel()
        panel.title = "Export Encrypted Portable Vault"
        panel.message = "Save your passphrase-encrypted .lavania-vault backup for USB storage or Mac-to-Mac migration."
        panel.canCreateDirectories = true
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "lavania-backup.lavania-vault"

        let response = panel.runModal()
        guard response == .OK, let destinationURL = panel.url else {
            return
        }

        let destinationPath = destinationURL.path
        Task {
            _ = await appState.exportEncryptedVault(
                destinationPath: destinationPath,
                passphrase: passphrase
            )
        }
    }

    private func chooseFolderAndExportReadable() {
        let panel = NSOpenPanel()
        panel.title = "Export Human-Readable Portable Folder"
        panel.message = "Choose a destination directory. Lavania will export L0-scrubbed Markdown notes, redacted playbooks, a redacted model snapshot, and README.txt."
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false

        let response = panel.runModal()
        guard response == .OK, let folderURL = panel.url else {
            return
        }

        let destinationDir = folderURL.path
        Task {
            _ = await appState.exportReadableFolder(destinationDir: destinationDir)
        }
    }

    private func chooseBundleForVerifyOrRestore() {
        let panel = NSOpenPanel()
        panel.title = "Select Encrypted Vault (.lavania-vault)"
        panel.message = "Choose a .lavania-vault backup file to verify its integrity or restore onto this Mac."
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false

        let response = panel.runModal()
        guard response == .OK, let bundleURL = panel.url else {
            return
        }

        verifyRestoreSheetItem = VerifyRestoreBundleItem(bundlePath: bundleURL.path)
    }
}

// MARK: - Encrypted Vault Export Passphrase Sheet

private struct VaultExportPassphraseSheet: View {
    let isBusy: Bool
    let onContinue: (String) -> Void
    let onCancel: () -> Void

    @State private var passphrase: String = ""
    @State private var confirmPassphrase: String = ""

    private var meetsMinLength: Bool {
        passphrase.count >= 8
    }

    private var matchesConfirmation: Bool {
        !confirmPassphrase.isEmpty && passphrase == confirmPassphrase
    }

    private var canSubmit: Bool {
        meetsMinLength && matchesConfirmation && !isBusy
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Encrypt Portable Vault")
                        .font(.title3.weight(.semibold))
                    Text("Set a strong passphrase (minimum 8 characters) to encrypt your .lavania-vault bundle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Passphrase")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    SecureField("Enter passphrase (at least 8 characters)", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Confirm Passphrase")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    SecureField("Re-enter passphrase to confirm", text: $confirmPassphrase)
                        .textFieldStyle(.roundedBorder)
                }

                HStack(spacing: 12) {
                    Label(
                        "At least 8 characters",
                        systemImage: meetsMinLength ? "checkmark.circle.fill" : "circle"
                    )
                    .font(.caption)
                    .foregroundStyle(meetsMinLength ? .green : .secondary)

                    Label(
                        "Passphrases match",
                        systemImage: matchesConfirmation ? "checkmark.circle.fill" : "circle"
                    )
                    .font(.caption)
                    .foregroundStyle(matchesConfirmation ? .green : .secondary)
                }
            }

            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.secondary)
                Text("Lavania never stores or logs this passphrase. If lost, the encrypted .lavania-vault bundle cannot be recovered.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(LavaniaTheme.subtleSurface)
            )

            Divider()

            HStack {
                Spacer()
                Button("Cancel") {
                    passphrase = ""
                    confirmPassphrase = ""
                    onCancel()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)

                Button {
                    let chosenPassphrase = passphrase
                    passphrase = ""
                    confirmPassphrase = ""
                    onContinue(chosenPassphrase)
                } label: {
                    Label("Choose Save Location...", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canSubmit)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}

// MARK: - Verify & Restore Vault Sheet

private struct VaultVerifyRestoreSheet: View {
    @Bindable var appState: AppState
    let onRestored: (VaultRestoreResult) -> Void
    let onClose: () -> Void

    @State private var bundlePath: String
    @State private var passphrase: String = ""
    @State private var verifyResult: VaultVerifyResult?
    @State private var restoreResult: VaultRestoreResult?
    @State private var showRestoreStepOne = false
    @State private var showRestoreStepTwo = false

    init(
        appState: AppState,
        initialBundlePath: String,
        onRestored: @escaping (VaultRestoreResult) -> Void,
        onClose: @escaping () -> Void
    ) {
        self.appState = appState
        self.onRestored = onRestored
        self.onClose = onClose
        _bundlePath = State(initialValue: initialBundlePath)
    }

    private var canRunVaultOp: Bool {
        !bundlePath.isEmpty && passphrase.count >= 8 && !appState.isBusyAction
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "externaldrive.badge.checkmark")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verify or Restore Portable Vault")
                        .font(.title3.weight(.semibold))
                    Text("Inspect cryptographic integrity before restoring onto this Mac")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    passphrase = ""
                    onClose()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Selected Vault Bundle")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Text(bundlePath)
                                .font(.caption.monospaced())
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .fill(LavaniaTheme.codeSurface)
                                )
                            Button("Change...") {
                                pickDifferentBundle()
                            }
                            .buttonStyle(.bordered)
                            .disabled(appState.isBusyAction)
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Vault Passphrase")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        SecureField("Enter bundle passphrase (min 8 characters)", text: $passphrase)
                            .textFieldStyle(.roundedBorder)
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task {
                                if let verified = await appState.verifyEncryptedVault(
                                    bundlePath: bundlePath,
                                    passphrase: passphrase
                                ) {
                                    verifyResult = verified
                                }
                            }
                        } label: {
                            Label("Verify Vault Integrity", systemImage: "checkmark.shield")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!canRunVaultOp)

                        Button(role: .destructive) {
                            showRestoreStepOne = true
                        } label: {
                            Label("Restore Vault", systemImage: "arrow.counterclockwise.circle")
                        }
                        .buttonStyle(.bordered)
                        .tint(.orange)
                        .disabled(!canRunVaultOp)

                        Spacer()
                    }

                    if let verifyResult {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                StatusBadge(
                                    text: verifyResult.valid ? "Manifest & Checksums Valid" : "Verification Failed",
                                    level: verifyResult.valid ? .active : .offline,
                                    systemImage: verifyResult.valid ? "checkmark.shield.fill" : "xmark.shield.fill"
                                )
                                PillTag(text: "\(verifyResult.fileCount) files", tint: .accentColor)
                                PillTag(
                                    text: verifyResult.includesVaultKeys ? "Includes Vault Keys" : "No Vault Keys",
                                    systemImage: "key.fill",
                                    tint: verifyResult.includesVaultKeys ? .green : .orange
                                )
                            }

                            KeyValueRow(label: "Schema Version", value: "v\(verifyResult.schemaVersion)")
                            KeyValueRow(label: "Lavania Version", value: verifyResult.lavaniaVersion)
                            KeyValueRow(label: "Created At", value: verifyResult.createdAt)

                            if !verifyResult.verifiedFiles.isEmpty {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Verified Files (\(verifyResult.verifiedFiles.count))")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    ScrollView {
                                        VStack(alignment: .leading, spacing: 3) {
                                            ForEach(verifyResult.verifiedFiles, id: \.self) { file in
                                                Text(file)
                                                    .font(.caption2.monospaced())
                                                    .foregroundStyle(.primary)
                                                    .frame(maxWidth: .infinity, alignment: .leading)
                                            }
                                        }
                                        .padding(8)
                                    }
                                    .frame(maxHeight: 110)
                                    .background(
                                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                                            .fill(LavaniaTheme.codeSurface)
                                    )
                                }
                            }
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(LavaniaTheme.subtleSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                        )
                    }

                    if let restoreResult {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                StatusBadge(
                                    text: restoreResult.restored ? "Restore Completed" : "Restore Incomplete",
                                    level: restoreResult.restored ? .active : .warning,
                                    systemImage: "checkmark.circle.fill"
                                )
                                PillTag(text: "\(restoreResult.fileCount) files", tint: .accentColor)
                                PillTag(
                                    text: "\(restoreResult.pseudonymRowsVerified) vault rows verified",
                                    tint: .green
                                )
                            }
                            KeyValueRow(label: "Target Root", value: restoreResult.targetRoot, monospaced: true)
                            if let backupPath = restoreResult.backupPath, !backupPath.isEmpty {
                                KeyValueRow(label: "Safety Backup", value: backupPath, monospaced: true)
                            }
                            Text(restoreResult.message)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(Color.green.opacity(0.08))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(Color.green.opacity(0.35), lineWidth: 1)
                        )
                    }
                }
            }

            Divider()

            HStack {
                Spacer()
                Button("Close") {
                    passphrase = ""
                    onClose()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 520)
        .alert("Restore Encrypted Vault? (Step 1 of 2)", isPresented: $showRestoreStepOne) {
            Button("Cancel", role: .cancel) {}
            Button("Continue...", role: .destructive) {
                showRestoreStepTwo = true
            }
        } message: {
            Text("Restoring this bundle will back up your current ~/.lavania directory to a timestamped safety folder, replace your local Personal Database and memory files, and re-import the Keychain pseudonym vault keys.")
        }
        .alert("Confirm Vault Restore (Step 2 of 2)", isPresented: $showRestoreStepTwo) {
            Button("Cancel", role: .cancel) {}
            Button("Restore Vault Now", role: .destructive) {
                let currentPath = bundlePath
                let currentPassphrase = passphrase
                Task {
                    if let restored = await appState.restoreEncryptedVault(
                        bundlePath: currentPath,
                        passphrase: currentPassphrase,
                        overwrite: true
                    ) {
                        restoreResult = restored
                        onRestored(restored)
                        passphrase = ""
                    }
                }
            }
        } message: {
            Text("Lavania verifies every file SHA-256 checksum before replacing live data. Are you sure you want to restore this encrypted vault onto this Mac now?")
        }
    }

    private func pickDifferentBundle() {
        let panel = NSOpenPanel()
        panel.title = "Select Encrypted Vault (.lavania-vault)"
        panel.message = "Choose a .lavania-vault backup file to verify or restore."
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false

        if panel.runModal() == .OK, let url = panel.url {
            bundlePath = url.path
            verifyResult = nil
            restoreResult = nil
        }
    }
}
