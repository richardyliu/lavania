import AppKit
import LavaniaAppCore
import SwiftUI

struct BriefView: View {
    @Bindable var appState: AppState
    @State private var selectedTab: BriefTab = .workReview
    @State private var selectedPeriod: BriefPeriodOption = .today
    @State private var autoListFilter: AutoListFilter = .open
    @State private var copiedMarkdown = false
    @State private var copiedPromptItemId: String?

    private enum BriefTab: String, CaseIterable, Identifiable {
        case workReview = "Work Review"
        case autoList = "Auto-List"

        var id: String { rawValue }
    }

    private enum BriefPeriodOption: String, CaseIterable, Identifiable {
        case today = "Today"
        case yesterday = "Yesterday"
        case pastSevenDays = "Past 7 Days"

        var id: String { rawValue }

        var periodKind: String {
            switch self {
            case .today, .yesterday:
                return "daily"
            case .pastSevenDays:
                return "weekly"
            }
        }

        func periodKey(referenceDate: Date = Date()) -> String {
            let calendar = Calendar(identifier: .iso8601)
            switch self {
            case .today:
                return Self.formatDay(referenceDate, calendar: calendar)
            case .yesterday:
                let yesterday = calendar.date(byAdding: .day, value: -1, to: referenceDate) ?? referenceDate
                return Self.formatDay(yesterday, calendar: calendar)
            case .pastSevenDays:
                let year = calendar.component(.yearForWeekOfYear, from: referenceDate)
                let week = calendar.component(.weekOfYear, from: referenceDate)
                return String(format: "%04d-W%02d", year, week)
            }
        }

        private static func formatDay(_ date: Date, calendar: Calendar) -> String {
            let comps = calendar.dateComponents([.year, .month, .day], from: date)
            let year = comps.year ?? 2026
            let month = comps.month ?? 1
            let day = comps.day ?? 1
            return String(format: "%04d-%02d-%02d", year, month, day)
        }
    }

    private enum AutoListFilter: String, CaseIterable, Identifiable {
        case open = "Open"
        case done = "Done"
        case all = "All"

        var id: String { rawValue }

        var apiStatus: String? {
            switch self {
            case .open:
                return "open"
            case .done:
                return "done"
            case .all:
                return nil
            }
        }
    }

    private var filteredAutoListItems: [AutoListItem] {
        switch autoListFilter {
        case .open:
            return appState.autoListItems.filter { $0.status.lowercased() == "open" }
        case .done:
            return appState.autoListItems.filter { $0.status.lowercased() == "done" }
        case .all:
            return appState.autoListItems
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Daily Brief & Auto-List",
                    subtitle: "Structured work reviews and extracted open loops ready for coding-agent handoff"
                ) {
                    Picker("View Mode", selection: $selectedTab) {
                        ForEach(BriefTab.allCases) { tab in
                            Text(tab.rawValue).tag(tab)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 240)
                }

                if appState.daemonReachable {
                    switch selectedTab {
                    case .workReview:
                        workReviewSection
                    case .autoList:
                        autoListSection
                    }
                } else {
                    OfflineDaemonCard(
                        title: "Daily Brief Unavailable Offline",
                        message: "Start the local Lavania daemon on \(appState.baseURL.absoluteString) to synthesize daily work reviews and extract Auto-List follow-ups.",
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
                await loadSelectedBrief()
                await appState.loadAutoList(status: autoListFilter.apiStatus)
            }
        }
        .onChange(of: selectedPeriod) { _, _ in
            guard appState.daemonReachable else { return }
            Task {
                await loadSelectedBrief()
            }
        }
        .onChange(of: autoListFilter) { _, newFilter in
            guard appState.daemonReachable else { return }
            Task {
                await appState.loadAutoList(status: newFilter.apiStatus)
            }
        }
    }

    // MARK: - Work Review

    private var workReviewSection: some View {
        VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
            SurfaceCard {
                HStack(spacing: 12) {
                    Picker("Period", selection: $selectedPeriod) {
                        ForEach(BriefPeriodOption.allCases) { period in
                            Text(period.rawValue).tag(period)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(maxWidth: 320)

                    Spacer(minLength: 8)

                    if let brief = appState.currentBrief, !brief.markdown.isEmpty {
                        Button {
                            LavaniaTheme.copyToPasteboard(brief.markdown)
                            copiedMarkdown = true
                            Task {
                                try? await Task.sleep(for: .seconds(2))
                                copiedMarkdown = false
                            }
                        } label: {
                            Label(
                                copiedMarkdown ? "Copied Markdown" : "Copy Markdown",
                                systemImage: copiedMarkdown ? "checkmark" : "doc.on.doc"
                            )
                        }
                        .buttonStyle(.bordered)
                    }

                    Button {
                        Task {
                            await appState.generateBrief(
                                periodKind: selectedPeriod.periodKind,
                                periodKey: selectedPeriod.periodKey()
                            )
                        }
                    } label: {
                        Label("Generate Review", systemImage: "sparkles")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBusyAction)
                }
            }

            if let brief = appState.currentBrief {
                executiveSummaryCard(brief)

                HStack(alignment: .top, spacing: 14) {
                    bulletListCard(
                        title: "Accomplishments",
                        subtitle: "Completed work and shipped outcomes",
                        systemImage: "checkmark.circle.fill",
                        tint: .green,
                        items: brief.accomplishments,
                        emptyText: "No accomplishments recorded for this period."
                    )

                    bulletListCard(
                        title: "Decisions",
                        subtitle: "Technical and product calls made",
                        systemImage: "arrow.triangle.branch",
                        tint: .accentColor,
                        items: brief.decisions,
                        emptyText: "No key decisions recorded for this period."
                    )
                }

                bulletListCard(
                    title: "Blockers & Open Loops",
                    subtitle: "Unresolved issues or pending follow-ups",
                    systemImage: "exclamationmark.triangle.fill",
                    tint: .orange,
                    items: brief.blockers,
                    emptyText: "No blockers identified for this period."
                )

                timeBreakdownCard(slices: brief.timeBreakdown)

                if !brief.citations.isEmpty {
                    briefCitationsCard(citations: brief.citations)
                }
            } else {
                SurfaceCard {
                    VStack(spacing: 14) {
                        Image(systemName: "doc.text.below.ecg")
                            .font(.system(size: 36, weight: .light))
                            .foregroundStyle(.secondary)
                        Text("No Review Generated for \(selectedPeriod.rawValue)")
                            .font(.title3.weight(.semibold))
                        Text("Generate a structured local review for \(selectedPeriod.periodKey()) summarizing accomplishments, decisions, blockers, and app focus breakdown.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 480)
                        Button {
                            Task {
                                await appState.generateBrief(
                                    periodKind: selectedPeriod.periodKind,
                                    periodKey: selectedPeriod.periodKey()
                                )
                            }
                        } label: {
                            Label("Generate Review", systemImage: "sparkles")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(appState.isBusyAction)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                }
            }
        }
    }

    private func executiveSummaryCard(_ brief: BriefPayload) -> some View {
        SurfaceCard(
            title: "Executive Summary",
            subtitle: "\(brief.periodKind.capitalized) review · \(brief.periodKey)",
            systemImage: "text.alignleft"
        ) {
            PillTag(
                text: "Generated \(brief.generatedAt)",
                systemImage: "clock",
                tint: .secondary
            )
        } content: {
            Text(brief.summary.isEmpty ? "No summary text available." : brief.summary)
                .font(.body)
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func bulletListCard(
        title: String,
        subtitle: String,
        systemImage: String,
        tint: Color,
        items: [String],
        emptyText: String
    ) -> some View {
        SurfaceCard(
            title: title,
            subtitle: subtitle,
            systemImage: systemImage
        ) {
            PillTag(text: "\(items.count)", tint: items.isEmpty ? .secondary : tint)
        } content: {
            if items.isEmpty {
                Text(emptyText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(items.enumerated()), id: \.offset) { _, entry in
                        HStack(alignment: .top, spacing: 8) {
                            Circle()
                                .fill(tint)
                                .frame(width: 6, height: 6)
                                .padding(.top, 6)
                            Text(entry)
                                .font(.subheadline)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }

    private func timeBreakdownCard(slices: [AppTimeSlice]) -> some View {
        SurfaceCard(
            title: "App Time Breakdown",
            subtitle: "Focused time distribution across active applications",
            systemImage: "chart.bar.fill"
        ) {
            PillTag(text: "\(slices.count) apps", tint: .accentColor)
        } content: {
            if slices.isEmpty {
                Text("No application time breakdown data recorded for this period.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(Array(slices.enumerated()), id: \.offset) { _, slice in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(slice.appName)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(formatMinutes(slice.minutes)) · \(formatPercent(slice.sharePct))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }

                            GeometryReader { geo in
                                let fraction = clampedShareFraction(slice.sharePct)
                                ZStack(alignment: .leading) {
                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                        .fill(LavaniaTheme.subtleSurface)
                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                        .fill(Color.accentColor.opacity(0.78))
                                        .frame(width: max(6, geo.size.width * fraction))
                                }
                            }
                            .frame(height: 8)
                        }
                    }
                }
            }
        }
    }

    private func briefCitationsCard(citations: [AskCitation]) -> some View {
        SurfaceCard(
            title: "Evidence & Citations",
            subtitle: "Source receipts backing this work review",
            systemImage: "doc.text.magnifyingglass"
        ) {
            PillTag(text: "\(citations.count) receipts", tint: .secondary)
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Array(citations.enumerated()), id: \.offset) { index, citation in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text("[\(citation.id.isEmpty ? "\(index + 1)" : citation.id)]")
                                .font(.caption.weight(.bold).monospacedDigit())
                                .foregroundStyle(Color.accentColor)
                            Text(citation.title.isEmpty ? "Receipt" : citation.title)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                            Spacer()
                            PillTag(text: citation.sourceType.replacingOccurrences(of: "_", with: " "), tint: .accentColor)
                            if let appName = nonEmpty(citation.appName) {
                                PillTag(text: appName, tint: .secondary)
                            }
                        }
                        if !citation.quote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Text("\"\(citation.quote)\"")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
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
    }

    // MARK: - Auto-List

    private var autoListSection: some View {
        VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
            SurfaceCard {
                HStack(spacing: 12) {
                    Picker("Filter", selection: $autoListFilter) {
                        ForEach(AutoListFilter.allCases) { filter in
                            Text(filter.rawValue).tag(filter)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 240)

                    PillTag(
                        text: "\(filteredAutoListItems.count) shown",
                        systemImage: "checklist",
                        tint: .secondary
                    )

                    Spacer(minLength: 8)

                    Button {
                        Task {
                            await appState.refreshAutoList()
                        }
                    } label: {
                        Label("Refresh Auto-List", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.isBusyAction)
                }
            }

            if filteredAutoListItems.isEmpty {
                SurfaceCard {
                    VStack(spacing: 14) {
                        Image(systemName: "checklist.checked")
                            .font(.system(size: 36, weight: .light))
                            .foregroundStyle(.secondary)
                        Text("No \(autoListFilter.rawValue) Auto-List Items")
                            .font(.title3.weight(.semibold))
                        Text("Refresh Auto-List to scan recent sessions, unresolved blockers, and upcoming calendar deadlines for actionable tasks with ready-to-paste coding-agent prompts.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 480)
                        Button {
                            Task {
                                await appState.refreshAutoList()
                            }
                        } label: {
                            Label("Refresh Auto-List", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(appState.isBusyAction)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                }
            } else {
                VStack(spacing: 12) {
                    ForEach(filteredAutoListItems, id: \.id) { item in
                        AutoListRowCard(
                            item: item,
                            isBusy: appState.isBusyAction,
                            copiedPrompt: copiedPromptItemId == item.id,
                            onCopyPrompt: {
                                LavaniaTheme.copyToPasteboard(item.suggestedAgentPrompt)
                                copiedPromptItemId = item.id
                                Task {
                                    try? await Task.sleep(for: .seconds(2))
                                    if copiedPromptItemId == item.id {
                                        copiedPromptItemId = nil
                                    }
                                }
                            },
                            onMarkStatus: { newStatus in
                                Task {
                                    await appState.updateAutoListStatus(itemId: item.id, status: newStatus)
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    // MARK: - Helpers

    private func loadSelectedBrief() async {
        await appState.loadBrief(
            periodKind: selectedPeriod.periodKind,
            periodKey: selectedPeriod.periodKey()
        )
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func formatMinutes(_ minutes: Double) -> String {
        formatMinutes(Int(minutes.rounded()))
    }

    private func formatMinutes(_ minutes: Int) -> String {
        let clamped = max(0, minutes)
        if clamped >= 60 {
            let hours = clamped / 60
            let rem = clamped % 60
            return rem == 0 ? "\(hours)h" : "\(hours)h \(rem)m"
        }
        return "\(clamped)m"
    }

    private func formatPercent(_ pct: Double) -> String {
        String(format: "%.0f%%", pct)
    }

    private func formatPercent(_ pct: Int) -> String {
        "\(pct)%"
    }

    private func clampedShareFraction(_ pct: Double) -> CGFloat {
        let normalized = pct > 1.0 ? pct / 100.0 : pct
        return CGFloat(min(max(normalized, 0.0), 1.0))
    }

    private func clampedShareFraction(_ pct: Int) -> CGFloat {
        clampedShareFraction(Double(pct))
    }
}

private struct AutoListRowCard: View {
    let item: AutoListItem
    let isBusy: Bool
    let copiedPrompt: Bool
    let onCopyPrompt: () -> Void
    let onMarkStatus: (String) -> Void

    @State private var showReceipt = false
    @State private var showPromptPreview = false

    private var priorityTint: Color {
        switch item.priority.lowercased() {
        case "high":
            return .red
        case "medium":
            return .orange
        default:
            return .secondary
        }
    }

    private var statusLevel: LavaniaStatusLevel {
        switch item.status.lowercased() {
        case "done":
            return .active
        case "dismissed":
            return .neutral
        default:
            return .warning
        }
    }

    var body: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            PillTag(
                                text: item.priority.capitalized,
                                systemImage: priorityIcon,
                                tint: priorityTint
                            )

                            StatusBadge(
                                text: item.status.capitalized,
                                level: statusLevel
                            )

                            if let sourceApp = nonEmpty(item.sourceApp) {
                                PillTag(text: sourceApp, systemImage: "app", tint: .secondary)
                            }

                            if let dueHint = nonEmpty(item.dueHint) {
                                PillTag(text: dueHint, systemImage: "calendar", tint: .accentColor)
                            }
                        }

                        Text(item.title)
                            .font(.headline)
                            .strikethrough(item.status.lowercased() == "done", color: .secondary)
                            .foregroundStyle(item.status.lowercased() == "done" ? .secondary : .primary)
                            .textSelection(.enabled)
                    }

                    Spacer(minLength: 8)
                }

                if !item.context.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(item.context)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let receipt = nonEmpty(item.receiptQuote) {
                    DisclosureGroup("Receipt Quote", isExpanded: $showReceipt) {
                        Text("\"\(receipt)\"")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(LavaniaTheme.codeSurface)
                            )
                            .padding(.top, 4)
                    }
                    .font(.caption.weight(.semibold))
                }

                if !item.suggestedAgentPrompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    DisclosureGroup("Suggested Agent Prompt", isExpanded: $showPromptPreview) {
                        Text(item.suggestedAgentPrompt)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(LavaniaTheme.codeSurface)
                            )
                            .padding(.top, 4)
                    }
                    .font(.caption.weight(.semibold))
                }

                Divider()

                HStack(spacing: 8) {
                    Button {
                        onCopyPrompt()
                    } label: {
                        Label(
                            copiedPrompt ? "Copied Agent Prompt" : "Copy Agent Prompt",
                            systemImage: copiedPrompt ? "checkmark" : "terminal"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(item.suggestedAgentPrompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .help("Copy ready-to-paste prompt for Claude Code, Codex, or Cursor")

                    Spacer(minLength: 8)

                    if item.status.lowercased() == "done" {
                        Button {
                            onMarkStatus("open")
                        } label: {
                            Label("Reopen", systemImage: "arrow.uturn.backward")
                        }
                        .buttonStyle(.bordered)
                        .disabled(isBusy)
                    } else {
                        Button {
                            onMarkStatus("done")
                        } label: {
                            Label("Mark Done", systemImage: "checkmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .disabled(isBusy)
                    }

                    if item.status.lowercased() != "dismissed" {
                        Button {
                            onMarkStatus("dismissed")
                        } label: {
                            Label("Dismiss", systemImage: "xmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .disabled(isBusy)
                    }
                }
            }
        }
    }

    private var priorityIcon: String {
        switch item.priority.lowercased() {
        case "high":
            return "flame.fill"
        case "medium":
            return "flag.fill"
        default:
            return "arrow.down.circle"
        }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
