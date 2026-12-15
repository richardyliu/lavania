import AppKit
import LavaniaAppCore
import SwiftUI

struct AskLavaniaView: View {
    @Bindable var appState: AppState
    @State private var questionInput: String = ""
    @State private var selectedRange: AskTimeRange = .allTime
    @State private var copiedTurnId: String?
    @State private var inspectedCitation: InspectedCitationItem?

    private struct InspectedCitationItem: Identifiable {
        let id = UUID()
        let citation: AskCitation
    }

    private enum AskTimeRange: String, CaseIterable, Identifiable {
        case allTime = "All Time"
        case sevenDays = "7 Days"
        case thirtyDays = "30 Days"

        var id: String { rawValue }

        var days: Int? {
            switch self {
            case .allTime:
                return nil
            case .sevenDays:
                return 7
            case .thirtyDays:
                return 30
            }
        }
    }

    private static let starterQuestions: [(title: String, prompt: String, icon: String)] = [
        (
            title: "Summarize today",
            prompt: "Summarize my work today",
            icon: "sun.max"
        ),
        (
            title: "Recall Notion notes",
            prompt: "What did I write in Notion about architecture?",
            icon: "doc.text.magnifyingglass"
        ),
        (
            title: "Open follow-ups",
            prompt: "What open tasks need follow-up?",
            icon: "checklist"
        ),
        (
            title: "Cross-domain insight",
            prompt: "Correlate my calendar travel with health metrics",
            icon: "calendar.badge.clock"
        )
    ]

    private let starterColumns = [
        GridItem(.adaptive(minimum: 250, maximum: 420), spacing: 12)
    ]

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                SectionHeader(
                    title: "Ask Lavania",
                    subtitle: "Grounded Q&A across your personal memory, imported notes, calendar, and health data"
                ) {
                    headerControls
                }
            }
            .padding(.horizontal, LavaniaTheme.pagePadding)
            .padding(.top, LavaniaTheme.pagePadding)
            .padding(.bottom, 14)

            Divider()

            if appState.daemonReachable {
                conversationArea
                Divider()
                composerBar
            } else {
                ScrollView {
                    OfflineDaemonCard(
                        title: "Ask Lavania Requires Local Daemon",
                        message: "Start the local Lavania daemon on \(appState.baseURL.absoluteString) to query your encrypted Personal Database with grounded receipts and 3-layer Privacy Firewall protection.",
                        isBusy: appState.isBusyAction,
                        onStartDaemon: {
                            Task { await appState.startLocalDaemon() }
                        },
                        onRetry: {
                            Task { await appState.refreshAll() }
                        }
                    )
                    .padding(LavaniaTheme.pagePadding)
                }
            }
        }
        .sheet(item: $inspectedCitation) { item in
            EvidenceInspectorSheet(
                appState: appState,
                citation: item.citation
            ) {
                inspectedCitation = nil
            }
        }
    }

    private var headerControls: some View {
        HStack(spacing: 10) {
            Menu {
                ForEach(AskTimeRange.allCases) { range in
                    Button {
                        selectedRange = range
                    } label: {
                        HStack {
                            Text(range.rawValue)
                            if selectedRange == range {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            } label: {
                PillTag(
                    text: "Range: \(selectedRange.rawValue)",
                    systemImage: "calendar",
                    tint: .accentColor
                )
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("Filter memory retrieval time range")

            Button {
                appState.clearAskHistory()
            } label: {
                Label("Clear Chat", systemImage: "trash")
            }
            .buttonStyle(.bordered)
            .disabled(appState.askHistory.isEmpty || appState.isAsking)
        }
    }

    private var conversationArea: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if appState.askHistory.isEmpty {
                        emptyWelcomeSection
                    } else {
                        ForEach(appState.askHistory, id: \.id) { turn in
                            chatTurnSection(turn)
                                .id(turn.id)
                        }
                    }

                    Color.clear
                        .frame(height: 1)
                        .id("ask-thread-bottom")
                }
                .padding(LavaniaTheme.pagePadding)
            }
            .onChange(of: appState.askHistory.count) { _, _ in
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo("ask-thread-bottom", anchor: .bottom)
                }
            }
            .onChange(of: appState.isAsking) { _, _ in
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo("ask-thread-bottom", anchor: .bottom)
                }
            }
        }
    }

    private var emptyWelcomeSection: some View {
        VStack(alignment: .leading, spacing: 18) {
            SurfaceCard(
                title: "Ask Anything From Your Local Memory",
                subtitle: "Every answer cites local receipts and stays protected by Lavania's 3-layer zero-leak Privacy Firewall",
                systemImage: "sparkles"
            ) {
                PillTag(text: selectedRange.rawValue, systemImage: "clock", tint: .accentColor)
            } content: {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Try a starter question or type your own below:")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    LazyVGrid(columns: starterColumns, spacing: 10) {
                        ForEach(Array(Self.starterQuestions.enumerated()), id: \.offset) { _, starter in
                            Button {
                                sendQuestion(starter.prompt)
                            } label: {
                                HStack(alignment: .top, spacing: 10) {
                                    Image(systemName: starter.icon)
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                        .frame(width: 20)
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(starter.title)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                        Text(starter.prompt)
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(.primary)
                                            .multilineTextAlignment(.leading)
                                    }
                                    Spacer(minLength: 4)
                                    Image(systemName: "arrow.up.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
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
                            .buttonStyle(.plain)
                            .disabled(appState.isAsking)
                        }
                    }
                }
            }
        }
    }

    private func chatTurnSection(_ turn: AskChatTurn) -> some View {
        let turnKey = String(describing: turn.id)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top) {
                Spacer(minLength: 48)
                VStack(alignment: .trailing, spacing: 4) {
                    Text(turn.question)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .fill(Color.accentColor.opacity(0.16))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(Color.accentColor.opacity(0.30), lineWidth: 1)
                        )

                    Text("You · \(turn.askedAt.formatted(date: .omitted, time: .shortened))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            if let response = turn.response {
                SurfaceCard {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 8) {
                            Image(systemName: "sparkles")
                                .foregroundStyle(Color.accentColor)
                            Text("Lavania")
                                .font(.subheadline.weight(.semibold))
                            PillTag(
                                text: response.mode.lowercased() == "llm"
                                    ? "Privacy-Protected LLM"
                                    : "Grounded Retrieval",
                                systemImage: response.mode.lowercased() == "llm" ? "lock.shield" : "magnifyingglass",
                                tint: response.mode.lowercased() == "llm" ? .green : .accentColor
                            )
                            PillTag(
                                text: LavaniaTheme.formatLatency(response.latencyMs),
                                systemImage: "timer",
                                tint: .secondary
                            )
                            Spacer(minLength: 8)
                            Button {
                                LavaniaTheme.copyToPasteboard(response.answer)
                                copiedTurnId = turnKey
                                Task {
                                    try? await Task.sleep(for: .seconds(2))
                                    if copiedTurnId == turnKey {
                                        copiedTurnId = nil
                                    }
                                }
                            } label: {
                                Label(
                                    copiedTurnId == turnKey ? "Copied" : "Copy Answer",
                                    systemImage: copiedTurnId == turnKey ? "checkmark" : "doc.on.doc"
                                )
                                .font(.caption.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        Text(response.answer)
                            .font(.body)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)

                        if !response.crossDomainLinks.isEmpty {
                            crossDomainLinksStrip(links: response.crossDomainLinks)
                        }

                        if !response.citations.isEmpty {
                            citationProvenanceChips(citations: response.citations)
                            EvidenceReceiptsDisclosure(
                                citations: response.citations,
                                onInspect: { citation in
                                    inspectedCitation = InspectedCitationItem(citation: citation)
                                }
                            )
                        }
                    }
                }
            } else if let errorMessage = turn.errorMessage, !errorMessage.isEmpty {
                SurfaceCard {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Unable to Complete Query")
                                .font(.subheadline.weight(.semibold))
                            Text(errorMessage)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                }
            } else {
                SurfaceCard {
                    HStack(spacing: 10) {
                        ProgressView()
                            .controlSize(.small)
                        Text("Searching local memory and assembling evidence receipts...")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func citationProvenanceChips(citations: [AskCitation]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.shield")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.green)
                Text("Verifiable Sources (click to inspect timeline context)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(Array(citations.enumerated()), id: \.offset) { _, citation in
                        Button {
                            inspectedCitation = InspectedCitationItem(citation: citation)
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: EvidenceFormatting.sourceIcon(for: citation.sourceType))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(EvidenceFormatting.sourceTint(for: citation.sourceType))
                                Text(EvidenceFormatting.chipLabel(for: citation))
                                    .font(.caption.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(EvidenceFormatting.sourceTint(for: citation.sourceType).opacity(0.11))
                            )
                            .overlay(
                                Capsule(style: .continuous)
                                    .strokeBorder(
                                        EvidenceFormatting.sourceTint(for: citation.sourceType).opacity(0.30),
                                        lineWidth: 1
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                        .help("Inspect exact source provenance and surrounding timeline context")
                    }
                }
            }
        }
        .padding(.top, 2)
    }

    private func crossDomainLinksStrip(links: [CrossDomainLink]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                Text("Cross-Domain Links")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(Array(links.enumerated()), id: \.offset) { _, link in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 6) {
                                PillTag(text: link.kind.replacingOccurrences(of: "_", with: " ").capitalized, tint: .accentColor)
                                ForEach(Array(link.sources.enumerated()), id: \.offset) { _, source in
                                    PillTag(text: source, tint: .secondary)
                                }
                            }
                            Text(link.summary)
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: 340, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(LavaniaTheme.subtleSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                        )
                    }
                }
            }
        }
        .padding(.top, 2)
    }

    private var composerBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                TextField("Ask Lavania about your work, notes, calendar, or health...", text: $questionInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .disabled(appState.isAsking)
                    .onSubmit {
                        submitInput()
                    }

                Button {
                    submitInput()
                } label: {
                    if appState.isAsking {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Label("Ask", systemImage: "paperplane.fill")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(questionInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isAsking)
            }

            HStack(spacing: 8) {
                Image(systemName: "lock.shield")
                    .font(.caption2)
                    .foregroundStyle(.green)
                Text("Zero-leak protected: outbound queries pass L0/L1/L2 Privacy Firewall before leaving your Mac.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Filter: \(selectedRange.rawValue)")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, LavaniaTheme.pagePadding)
        .padding(.vertical, 12)
        .background(LavaniaTheme.cardBackground, ignoresSafeAreaEdges: [])
    }

    private func submitInput() {
        let trimmed = questionInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !appState.isAsking else { return }
        questionInput = ""
        sendQuestion(trimmed)
    }

    private func sendQuestion(_ prompt: String) {
        let days = selectedRange.days
        Task {
            await appState.sendAskQuestion(prompt, days: days)
        }
    }
}

private struct EvidenceReceiptsDisclosure: View {
    let citations: [AskCitation]
    let onInspect: (AskCitation) -> Void
    @State private var isExpanded: Bool = false

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Array(citations.enumerated()), id: \.offset) { index, citation in
                    citationRow(citation, fallbackIndex: index + 1)
                }
            }
            .padding(.top, 8)
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "doc.text.magnifyingglass")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text("Evidence & Receipts (\(citations.count))")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(LavaniaTheme.subtleSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }

    private func citationRow(_ citation: AskCitation, fallbackIndex: Int) -> some View {
        let citationLabel = citation.id.isEmpty ? "[\(fallbackIndex)]" : "[\(citation.id)]"
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(citationLabel)
                    .font(.caption.weight(.bold).monospacedDigit())
                    .foregroundStyle(Color.accentColor)

                Text(citation.title.isEmpty ? "Memory Receipt" : citation.title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                Spacer(minLength: 6)

                PillTag(text: citation.sourceType.replacingOccurrences(of: "_", with: " "), tint: .accentColor)

                if let appName = nonEmpty(citation.appName) {
                    PillTag(text: appName, systemImage: "app", tint: .secondary)
                }

                if citation.isDirectEvidence {
                    PillTag(text: "Direct", systemImage: "checkmark.seal", tint: .green)
                }

                Button {
                    onInspect(citation)
                } label: {
                    Label("Inspect", systemImage: "magnifyingglass")
                        .font(.caption2.weight(.medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }

            if let timestamp = nonEmpty(citation.timestamp) {
                Text(timestamp)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if !citation.quote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text("\"\(citation.quote)\"")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(LavaniaTheme.codeSurface)
                    )
            }
        }
        .padding(10)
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

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

// MARK: - Wave 3: Evidence Provenance Formatting & Inspector Sheet

private enum EvidenceFormatting {
    static func sourceLabel(sourceType: String, appName: String?) -> String {
        switch sourceType.lowercased() {
        case "audio":
            return "Audio"
        case "calendar":
            return "Calendar"
        case "health":
            return "Health"
        default:
            if let app = appName?.trimmingCharacters(in: .whitespacesAndNewlines), !app.isEmpty {
                return app
            }
            let cleaned = sourceType.replacingOccurrences(of: "_", with: " ").trimmingCharacters(in: .whitespacesAndNewlines)
            return cleaned.isEmpty ? "Source" : cleaned.capitalized
        }
    }

    static func shortTime(_ isoTimestamp: String?) -> String? {
        guard let raw = isoTimestamp?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }

        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: raw) {
            return formatHHMM(date)
        }

        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        if let date = standard.date(from: raw) {
            return formatHHMM(date)
        }

        if let tIndex = raw.firstIndex(of: "T") {
            let afterT = raw[raw.index(after: tIndex)...]
            if afterT.count >= 5 {
                let slice = String(afterT.prefix(5))
                if slice.contains(":") {
                    return slice
                }
            }
        }
        return nil
    }

    static func chipLabel(for citation: AskCitation) -> String {
        let label = sourceLabel(sourceType: citation.sourceType, appName: citation.appName)
        if let time = shortTime(citation.timestamp) {
            return "[\(label) · \(time)]"
        }
        return "[\(label)]"
    }

    static func sourceIcon(for sourceType: String) -> String {
        switch sourceType.lowercased() {
        case "audio":
            return "waveform"
        case "calendar":
            return "calendar"
        case "health":
            return "heart.fill"
        case "memory":
            return "doc.text"
        case "block":
            return "square.stack.3d.up"
        default:
            return "macwindow"
        }
    }

    static func sourceTint(for sourceType: String) -> Color {
        switch sourceType.lowercased() {
        case "audio":
            return .purple
        case "calendar":
            return .orange
        case "health":
            return .red
        case "memory":
            return .teal
        default:
            return .accentColor
        }
    }

    private static func formatHHMM(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        return formatter.string(from: date)
    }
}

private struct EvidenceInspectorSheet: View {
    let appState: AppState
    let citation: AskCitation
    let onClose: () -> Void

    @State private var context: EvidenceContextDTO?
    @State private var isLoading: Bool = false
    @State private var loadError: String?

    private var resolvedTitle: String {
        if let ctxTitle = nonEmpty(context?.title) {
            return ctxTitle
        }
        return nonEmpty(citation.title) ?? "Evidence Receipt"
    }

    private var resolvedSourceType: String {
        nonEmpty(context?.sourceType) ?? citation.sourceType
    }

    private var resolvedTimestamp: String? {
        nonEmpty(context?.timestamp) ?? nonEmpty(citation.timestamp)
    }

    private var resolvedAppName: String? {
        nonEmpty(context?.appName) ?? nonEmpty(citation.appName)
    }

    private var resolvedWindowTitle: String? {
        nonEmpty(context?.windowTitle) ?? nonEmpty(citation.windowTitle)
    }

    private var resolvedUrlDomain: String? {
        nonEmpty(context?.urlDomain) ?? nonEmpty(citation.urlDomain)
    }

    private var resolvedSpeaker: String? {
        nonEmpty(context?.speaker) ?? nonEmpty(citation.speaker)
    }

    private var resolvedExcerpt: String {
        if let ctxExcerpt = nonEmpty(context?.excerpt) {
            return ctxExcerpt
        }
        return citation.resolvedExcerpt
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: EvidenceFormatting.sourceIcon(for: resolvedSourceType))
                    .font(.title2)
                    .foregroundStyle(EvidenceFormatting.sourceTint(for: resolvedSourceType))

                VStack(alignment: .leading, spacing: 2) {
                    Text("Evidence Inspector")
                        .font(.title3.weight(.semibold))
                    Text(resolvedTitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                if let evidenceId = context?.evidenceId ?? citation.resolvedEvidenceId {
                    PillTag(text: evidenceId, systemImage: "number", tint: .secondary)
                }

                Button("Close") {
                    onClose()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
            }
            .padding(18)
            .background(LavaniaTheme.cardBackground)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    metadataCard
                    excerptCard
                    timelineContextCard
                }
                .padding(20)
            }
        }
        .frame(width: 640, height: 540)
        .background(LavaniaTheme.subtleSurface)
        .task {
            await loadEvidenceContext()
        }
    }

    private var metadataCard: some View {
        SurfaceCard(
            title: "Source Provenance",
            subtitle: "Verified local source metadata backing this citation",
            systemImage: "checkmark.seal.fill"
        ) {
            PillTag(
                text: resolvedSourceType.replacingOccurrences(of: "_", with: " ").capitalized,
                systemImage: EvidenceFormatting.sourceIcon(for: resolvedSourceType),
                tint: EvidenceFormatting.sourceTint(for: resolvedSourceType)
            )
        } content: {
            VStack(spacing: 8) {
                if let timestamp = resolvedTimestamp {
                    KeyValueRow(label: "Timestamp", value: timestamp, monospaced: true)
                    Divider()
                }
                if let appName = resolvedAppName {
                    KeyValueRow(label: "Application", value: appName)
                    Divider()
                }
                if let windowTitle = resolvedWindowTitle {
                    KeyValueRow(label: "Window Title", value: windowTitle)
                    Divider()
                }
                if let domain = resolvedUrlDomain {
                    KeyValueRow(label: "Domain", value: domain, monospaced: true)
                    Divider()
                }
                if let speaker = resolvedSpeaker {
                    KeyValueRow(label: "Speaker", value: speaker)
                    Divider()
                }
                KeyValueRow(
                    label: "Evidence Reference",
                    value: context?.evidenceId ?? citation.resolvedEvidenceId ?? citation.id,
                    monospaced: true
                )
            }
        }
    }

    private var excerptCard: some View {
        SurfaceCard(
            title: "Scrubbed Evidence Excerpt",
            subtitle: "Passed through L0 deterministic secret scrubbing locally",
            systemImage: "quote.opening"
        ) {
            StatusBadge(text: "L0 Scrubbed", level: .active, systemImage: "lock.shield")
        } content: {
            Text(resolvedExcerpt.isEmpty ? "(No excerpt available)" : resolvedExcerpt)
                .font(.system(.callout, design: .monospaced))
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

    private var timelineContextCard: some View {
        SurfaceCard(
            title: "Surrounding Timeline Context (±5 min)",
            subtitle: "Neighboring local activity captured around this exact moment",
            systemImage: "clock.arrow.circlepath"
        ) {
            if isLoading {
                ProgressView()
                    .controlSize(.small)
            } else if let count = context?.surroundingEvents.count {
                PillTag(text: "\(count) events", tint: .accentColor)
            }
        } content: {
            if isLoading {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading surrounding timeline context...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else if let loadError {
                Text("Could not load extended ±5 min timeline context: \(loadError)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if let events = context?.surroundingEvents, !events.isEmpty {
                VStack(spacing: 8) {
                    ForEach(events) { event in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                if let time = EvidenceFormatting.shortTime(event.timestamp) {
                                    Text(time)
                                        .font(.caption.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(Color.accentColor)
                                }
                                PillTag(
                                    text: EvidenceFormatting.sourceLabel(
                                        sourceType: event.sourceType,
                                        appName: event.appName
                                    ),
                                    systemImage: EvidenceFormatting.sourceIcon(for: event.sourceType),
                                    tint: EvidenceFormatting.sourceTint(for: event.sourceType)
                                )
                                if let window = nonEmpty(event.windowTitle) {
                                    Text(window)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                }
                                Spacer()
                            }

                            if !event.summary.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Text(event.summary)
                                    .font(.caption)
                                    .foregroundStyle(.primary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }

                            if !event.excerpt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Text(event.excerpt)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(3)
                            }
                        }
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
            } else {
                Text("No surrounding timeline events were found within ±5 minutes of this receipt.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func loadEvidenceContext() async {
        guard let evidenceId = citation.resolvedEvidenceId else {
            return
        }
        isLoading = true
        loadError = nil
        defer { isLoading = false }

        do {
            context = try await appState.fetchEvidenceContext(
                evidenceId: evidenceId,
                windowMinutes: 5
            )
        } catch {
            loadError = error.localizedDescription
        }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
