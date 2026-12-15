import AppKit
import LavaniaAppCore
import SwiftUI

struct OnboardingSheetView: View {
    @Bindable var appState: AppState

    @State private var currentStep: Int = 0
    @State private var quickQuestion: String = ""
    @State private var didCompleteFirstAsk: Bool = false
    @State private var copiedCliSnippet: Bool = false
    @State private var isRefreshingPermissions: Bool = false

    private static let accessibilitySettingsURL = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    )!

    private static let starterPrompts: [(title: String, prompt: String, icon: String)] = [
        (
            title: "Today's Work",
            prompt: "What have I worked on today?",
            icon: "sun.max.fill"
        ),
        (
            title: "Upcoming Schedule",
            prompt: "Summarize my upcoming schedule",
            icon: "calendar"
        ),
        (
            title: "Recent Activity",
            prompt: "Show recent captures",
            icon: "clock.arrow.circlepath"
        )
    ]

    private static let defaultCliSnippet = """
    ## Lavania Local Personal Memory
    Before asking the user to repeat recent work context, query their local Lavania memory:
    - Search: `lavania query "<keywords>" --since 24h --json`
    - Timeline: `lavania timeline --since 4h --json`
    - Verify receipt: `lavania evidence <evidence_id> --json`
    """

    private let stepTitles = [
        "Hardware Ready",
        "Local Context",
        "First Question"
    ]

    private var accessibilityGranted: Bool {
        appState.overview?.permissions.accessibility
            ?? appState.onboardingState?.accessibilityGranted
            ?? false
    }

    private var edgeReady: Bool {
        if let edge = appState.overview?.edge {
            return edge.healthy || edge.weightsDownloaded
        }
        return appState.onboardingState?.edgeReady ?? false
    }

    private var captureRunning: Bool {
        if let overview = appState.overview {
            return overview.daemonRunning && !overview.capturePaused
        }
        return appState.onboardingState?.captureRunning ?? false
    }

    private var latestAskTurn: AskChatTurn? {
        appState.askHistory.last
    }

    var body: some View {
        VStack(spacing: 0) {
            headerSection

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch currentStep {
                    case 0:
                        stepOneHardwareReady
                    case 1:
                        stepTwoLocalContext
                    default:
                        stepThreeFirstQuestion
                    }
                }
                .padding(24)
            }

            Divider()

            footerSection
        }
        .frame(width: 660, height: 560)
        .background(LavaniaTheme.subtleSurface)
        .onAppear {
            if appState.onboardingState?.firstAskCompleted == true || !appState.askHistory.isEmpty {
                didCompleteFirstAsk = true
            }
        }
    }

    // MARK: - Header & Stepper

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "circle.hexagongrid.fill")
                    .font(.title)
                    .foregroundStyle(Color.accentColor)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Welcome to Lavania")
                        .font(.title2.weight(.semibold))
                    Text("60-Second Zero-Account Quick Setup")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button("Skip for Now") {
                    appState.dismissOnboardingForNow()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .keyboardShortcut(.cancelAction)
            }

            HStack(spacing: 10) {
                ForEach(Array(stepTitles.enumerated()), id: \.offset) { index, title in
                    stepPill(index: index, title: title)
                    if index < stepTitles.count - 1 {
                        Rectangle()
                            .fill(index < currentStep ? Color.accentColor.opacity(0.55) : LavaniaTheme.cardBorder)
                            .frame(height: 1)
                    }
                }
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 18)
        .background(LavaniaTheme.cardBackground)
    }

    private func stepPill(index: Int, title: String) -> some View {
        let isCurrent = index == currentStep
        let isDone = index < currentStep

        return Button {
            currentStep = index
        } label: {
            HStack(spacing: 6) {
                ZStack {
                    Circle()
                        .fill(
                            isDone
                                ? Color.green
                                : (isCurrent ? Color.accentColor : Color.secondary.opacity(0.22))
                        )
                        .frame(width: 20, height: 20)

                    if isDone {
                        Image(systemName: "checkmark")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.white)
                    } else {
                        Text("\(index + 1)")
                            .font(.caption2.weight(.bold).monospacedDigit())
                            .foregroundStyle(isCurrent ? .white : .secondary)
                    }
                }

                Text(title)
                    .font(.caption.weight(isCurrent ? .semibold : .medium))
                    .foregroundStyle(isCurrent ? .primary : .secondary)
                    .lineLimit(1)
            }
            .fixedSize()
        }
        .buttonStyle(.plain)
    }

    // MARK: - Step 1: Hardware Ready

    private var stepOneHardwareReady: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.title3)
                    .foregroundStyle(.green)
                Text("100% Local · No Account Required · No Cloud Key Needed")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.green.opacity(0.11))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.green.opacity(0.32), lineWidth: 1)
            )

            SurfaceCard(
                title: "Your Mac Is Ready for Sovereign Local Memory",
                subtitle: "Lavania automatically profiles your Apple Silicon hardware to select the optimal on-device Liquid AI LFM tier",
                systemImage: "cpu.fill"
            ) {
                if let hw = appState.overview?.hardware {
                    StatusBadge(text: "Tier \(hw.tier)", level: .active, systemImage: "bolt.fill")
                } else {
                    StatusBadge(text: "Local Runtime", level: appState.daemonReachable ? .active : .warning)
                }
            } content: {
                VStack(alignment: .leading, spacing: 10) {
                    if let hw = appState.overview?.hardware {
                        KeyValueRow(
                            label: "Detected Chip",
                            value: hw.chipBrand.isEmpty ? hw.arch : hw.chipBrand
                        )
                        Divider()
                        KeyValueRow(
                            label: "Unified Memory",
                            value: LavaniaTheme.formatGigabytes(hw.totalRamGb)
                        )
                        Divider()
                        KeyValueRow(
                            label: "Recommended On-Device LFM Tier",
                            value: "\(hw.tierLabel) · \(hw.edgeModel)",
                            monospaced: true
                        )
                        Divider()
                        KeyValueRow(
                            label: "Acceleration Backend",
                            value: hw.hasMetal ? "\(hw.edgeBackend.uppercased()) (Apple Metal)" : hw.edgeBackend.uppercased()
                        )
                    } else if let summary = appState.onboardingState?.hardwareSummary, !summary.isEmpty {
                        KeyValueRow(label: "Hardware Summary", value: summary)
                    } else {
                        Text("Hardware telemetry will appear as soon as the local Lavania daemon responds on \(appState.baseURL.absoluteString).")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    HStack(spacing: 8) {
                        PillTag(
                            text: edgeReady ? "Edge Runtime Ready" : "Edge On-Demand",
                            systemImage: "sparkles",
                            tint: edgeReady ? .green : .secondary
                        )
                        PillTag(
                            text: captureRunning ? "Capture Active" : "Capture Idle",
                            systemImage: "waveform.path.ecg",
                            tint: captureRunning ? .green : .orange
                        )
                        PillTag(
                            text: "Zero Cloud Sign-In",
                            systemImage: "person.crop.circle.badge.xmark",
                            tint: .accentColor
                        )
                    }
                    .padding(.top, 4)
                }
            }

            Text("Advanced sovereignty controls—3-Layer Cloud Privacy Firewall, Scoped MCP Tokens, Portable Vault, and Playbooks—are always available in the sidebar whenever you want them.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Step 2: 1-Click Accessibility Permission

    private var stepTwoLocalContext: some View {
        VStack(alignment: .leading, spacing: 16) {
            SurfaceCard(
                title: "Enable Local Context (1-Click Permission)",
                subtitle: "Accessibility lets Lavania read structured window titles and active text strictly on-device without constant screenshots",
                systemImage: "accessibility"
            ) {
                StatusBadge(
                    text: accessibilityGranted ? "Granted" : "Permission Needed",
                    level: accessibilityGranted ? .active : .warning,
                    systemImage: accessibilityGranted ? "checkmark.circle.fill" : "exclamationmark.circle.fill"
                )
            } content: {
                VStack(alignment: .leading, spacing: 14) {
                    Text(
                        accessibilityGranted
                            ? "Accessibility access is enabled. Lavania can index foreground context locally while automatically skipping private browser windows, password managers, and banking sites."
                            : "Click Open System Settings and toggle Lavania on under Privacy & Security > Accessibility. You can still continue setup right now and grant this later."
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 10) {
                        Button {
                            NSWorkspace.shared.open(Self.accessibilitySettingsURL)
                        } label: {
                            Label("Open System Settings", systemImage: "gearshape")
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            Task {
                                isRefreshingPermissions = true
                                await appState.refreshAll()
                                if appState.daemonReachable {
                                    await appState.loadOnboardingState()
                                }
                                isRefreshingPermissions = false
                            }
                        } label: {
                            if isRefreshingPermissions {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Label("Refresh Status", systemImage: "arrow.clockwise")
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(isRefreshingPermissions)

                        Spacer()
                    }
                }
            }

            if let permissions = appState.overview?.permissions {
                SurfaceCard(
                    title: "Optional On-Device OCR",
                    subtitle: "Reads text from apps that do not expose Accessibility elements, strictly on Apple Silicon",
                    systemImage: "text.viewfinder"
                ) {
                    StatusBadge(
                        text: permissions.ocrEnabled ? "Enabled" : "Optional",
                        level: permissions.ocrEnabled ? .active : .neutral
                    )
                } content: {
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Enable On-Device OCR (\(permissions.ocrBackend))")
                                .font(.subheadline.weight(.medium))
                            Text(
                                permissions.ocrRuntimeAvailable && permissions.ocrModelsAvailable
                                    ? "Runs locally with zero cloud upload. Never required to continue."
                                    : "OCR runtime or models are not yet ready (\(permissions.ocrState)); you can enable this anytime in Permissions."
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }

                        Spacer()

                        Toggle(
                            "On-Device OCR",
                            isOn: Binding(
                                get: { permissions.ocrEnabled },
                                set: { newValue in
                                    Task {
                                        await appState.setLocalOCREnabled(newValue)
                                    }
                                }
                            )
                        )
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .disabled(
                            appState.isBusyAction
                                || (!permissions.ocrEnabled
                                    && (!permissions.ocrRuntimeAvailable || !permissions.ocrModelsAvailable))
                        )
                    }
                }
            }
        }
    }

    // MARK: - Step 3: Ask Your First Question

    private var stepThreeFirstQuestion: some View {
        VStack(alignment: .leading, spacing: 16) {
            SurfaceCard(
                title: "Ask Your First Question",
                subtitle: "Try a one-click starter prompt or type anything to query your local memory with verifiable receipts",
                systemImage: "sparkles"
            ) {
                if didCompleteFirstAsk {
                    StatusBadge(text: "First Ask Complete", level: .active, systemImage: "checkmark.seal.fill")
                }
            } content: {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 8) {
                        TextField("Ask Lavania a question...", text: $quickQuestion)
                            .textFieldStyle(.roundedBorder)
                            .disabled(appState.isAsking || !appState.daemonReachable)
                            .onSubmit {
                                runQuickAsk(quickQuestion)
                            }

                        Button {
                            runQuickAsk(quickQuestion)
                        } label: {
                            if appState.isAsking {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Label("Ask", systemImage: "paperplane.fill")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(
                            quickQuestion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || appState.isAsking
                                || !appState.daemonReachable
                        )
                    }

                    HStack(spacing: 8) {
                        ForEach(Array(Self.starterPrompts.enumerated()), id: \.offset) { _, item in
                            Button {
                                quickQuestion = item.prompt
                                runQuickAsk(item.prompt)
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: item.icon)
                                        .font(.caption)
                                        .foregroundStyle(Color.accentColor)
                                    Text(item.title)
                                        .font(.caption.weight(.medium))
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(LavaniaTheme.subtleSurface)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(appState.isAsking || !appState.daemonReachable)
                            .help(item.prompt)
                        }
                    }

                    if let turn = latestAskTurn {
                        Divider()
                        VStack(alignment: .leading, spacing: 6) {
                            Text(turn.question)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)

                            if let response = turn.response {
                                Text(response.answer)
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                                    .lineLimit(5)
                                    .fixedSize(horizontal: false, vertical: true)
                            } else if let err = turn.errorMessage {
                                Text(err)
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            } else {
                                HStack(spacing: 8) {
                                    ProgressView()
                                        .controlSize(.small)
                                    Text("Searching local memory...")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(LavaniaTheme.subtleSurface)
                        )
                    }
                }
            }

            HStack(spacing: 10) {
                Button {
                    let snippet = appState.lastShimResult?.claudeMdSnippet ?? Self.defaultCliSnippet
                    LavaniaTheme.copyToPasteboard(snippet)
                    copiedCliSnippet = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedCliSnippet = false
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: copiedCliSnippet ? "checkmark" : "terminal")
                            .font(.caption.weight(.semibold))
                        Text(
                            copiedCliSnippet
                                ? "Copied CLI Snippet"
                                : "Copy CLI Snippet for Claude Code / Cursor"
                        )
                        .font(.caption.weight(.semibold))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(
                        Capsule(style: .continuous)
                            .fill(Color.accentColor.opacity(0.12))
                    )
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(Color.accentColor.opacity(0.28), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

                Spacer()

                Text("You can install the ~/.local/bin/lavania shim anytime in Connect Agents.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack(spacing: 12) {
            if currentStep > 0 {
                Button("Back") {
                    currentStep = max(0, currentStep - 1)
                }
                .buttonStyle(.bordered)
            }

            Spacer()

            if currentStep < stepTitles.count - 1 {
                Button("Continue") {
                    currentStep = min(stepTitles.count - 1, currentStep + 1)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            } else {
                Button {
                    Task {
                        if appState.daemonReachable {
                            await appState.completeOnboarding(
                                skippedCloudSetup: true,
                                firstAskCompleted: didCompleteFirstAsk
                            )
                        } else {
                            appState.dismissOnboardingForNow()
                        }
                        appState.selectedSection = .ask
                    }
                } label: {
                    Label("Finish Setup", systemImage: "checkmark.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
        .background(LavaniaTheme.cardBackground)
    }

    private func runQuickAsk(_ prompt: String) {
        let trimmed = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !appState.isAsking else { return }
        didCompleteFirstAsk = true
        Task {
            await appState.sendAskQuestion(trimmed, days: 7)
        }
    }
}
