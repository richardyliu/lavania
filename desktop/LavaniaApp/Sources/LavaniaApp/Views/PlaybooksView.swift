import AppKit
import LavaniaAppCore
import SwiftUI
import UniformTypeIdentifiers

struct PlaybooksView: View {
    @Bindable var appState: AppState
    @State private var selectedFilter: PlaybookFilter = .all
    @State private var selectedPlaybookId: String?

    @State private var draftTitle: String = ""
    @State private var draftDescription: String = ""
    @State private var draftTriggersText: String = ""
    @State private var draftStepsText: String = ""
    @State private var hasUnsavedChanges: Bool = false

    @State private var feedbackToast: PlaybookToast?

    private enum PlaybookFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case observed = "Observed"
        case imported = "Imported"
        case cases = "Cases"

        var id: String { rawValue }

        func matches(_ item: PlaybookItem) -> Bool {
            let kind = item.sourceKind.lowercased()
            switch self {
            case .all:
                return true
            case .observed:
                return kind == "observed"
            case .imported:
                return kind == "imported"
            case .cases:
                return kind == "case" || kind == "cases"
            }
        }
    }

    private struct PlaybookToast: Equatable {
        let title: String
        let detail: String
        let categories: [String]
        let isError: Bool
        let exportedFilePath: String?
    }

    private var filteredPlaybooks: [PlaybookItem] {
        appState.playbooks.filter { selectedFilter.matches($0) }
    }

    private var selectedPlaybook: PlaybookItem? {
        if let selectedPlaybookId,
           let matched = filteredPlaybooks.first(where: { $0.id == selectedPlaybookId })
        {
            return matched
        }
        return filteredPlaybooks.first
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                SectionHeader(
                    title: "Playbooks",
                    subtitle: "Observed workflows, imported playbooks, and zero-leak shareable `.lavania-playbook.json` templates"
                ) {
                    headerActions
                }

                if let toast = feedbackToast {
                    toastBanner(toast)
                }
            }
            .padding(.horizontal, LavaniaTheme.pagePadding)
            .padding(.top, LavaniaTheme.pagePadding)
            .padding(.bottom, 14)

            Divider()

            if appState.daemonReachable {
                masterDetailContent
            } else {
                ScrollView {
                    OfflineDaemonCard(
                        title: "Playbook Hub Unavailable Offline",
                        message: "Start the local Lavania daemon on \(appState.baseURL.absoluteString) to browse observed workflows, toggle MCP availability, or export redacted playbooks.",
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
        .task {
            if appState.daemonReachable {
                await appState.loadPlaybooks()
                syncSelectionAndDraft()
            }
        }
        .onChange(of: selectedPlaybookId) { _, _ in
            loadDraft(from: selectedPlaybook)
        }
        .onChange(of: selectedFilter) { _, _ in
            syncSelectionAndDraft()
        }
        .onChange(of: appState.playbooks) { _, _ in
            syncSelectionAndDraft()
        }
    }

    private var headerActions: some View {
        HStack(spacing: 8) {
            Button {
                importPlaybookFromDisk()
            } label: {
                Label("Import Playbook", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(.borderedProminent)
            .disabled(!appState.daemonReachable || appState.isBusyAction)

            Button {
                Task {
                    await appState.loadPlaybooks()
                    syncSelectionAndDraft()
                }
            } label: {
                Label("Reload", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .disabled(!appState.daemonReachable || appState.isBusyAction)
        }
    }

    private func toastBanner(_ toast: PlaybookToast) -> some View {
        let tint: Color = toast.isError ? .red : .green
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: toast.isError ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                .font(.title3)
                .foregroundStyle(tint)

            VStack(alignment: .leading, spacing: 4) {
                Text(toast.title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(toast.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                if !toast.categories.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(Array(toast.categories.enumerated()), id: \.offset) { _, category in
                                PillTag(text: category, tint: tint)
                            }
                        }
                    }
                    .padding(.top, 2)
                }
            }

            Spacer(minLength: 8)

            if let path = toast.exportedFilePath {
                Button {
                    LavaniaTheme.revealInFinder(path: path)
                } label: {
                    Label("Reveal", systemImage: "folder")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Button {
                feedbackToast = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(tint.opacity(0.12))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(tint.opacity(0.30), lineWidth: 1)
        )
    }

    private var masterDetailContent: some View {
        HStack(spacing: 0) {
            masterListPane
                .frame(minWidth: 270, idealWidth: 310, maxWidth: 340)

            Divider()

            detailEditorPane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var masterListPane: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                Picker("Filter Playbooks", selection: $selectedFilter) {
                    ForEach(PlaybookFilter.allCases) { filter in
                        Text(filter.rawValue).tag(filter)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                HStack {
                    Text("\(filteredPlaybooks.count) playbooks")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    let enabledCount = filteredPlaybooks.filter { $0.enabled }.count
                    Text("\(enabledCount) active for MCP")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)

            Divider()

            if filteredPlaybooks.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "book.pages")
                        .font(.system(size: 30, weight: .light))
                        .foregroundStyle(.secondary)
                    Text("No Playbooks Found")
                        .font(.subheadline.weight(.semibold))
                    Text("Build your Personal Model to discover observed workflows or import a `.lavania-playbook.json` file.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding(20)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(filteredPlaybooks, id: \.id) { playbook in
                            playbookRow(playbook)
                        }
                    }
                    .padding(10)
                }
            }
        }
        .background(LavaniaTheme.cardBackground.opacity(0.6), ignoresSafeAreaEdges: [])
    }

    private func playbookRow(_ playbook: PlaybookItem) -> some View {
        let isSelected = selectedPlaybook?.id == playbook.id
        return Button {
            selectedPlaybookId = playbook.id
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top, spacing: 6) {
                    Text(playbook.title.isEmpty ? "Untitled Playbook" : playbook.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    Spacer(minLength: 4)
                    StatusDot(level: playbook.enabled ? .active : .neutral, size: 7)
                        .padding(.top, 4)
                }

                if !playbook.description.isEmpty {
                    Text(playbook.description)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                }

                HStack(spacing: 6) {
                    PillTag(text: playbook.sourceKind.capitalized, tint: sourceKindTint(playbook.sourceKind))
                    Text("\(playbook.steps.count) steps")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if playbook.evidenceCount > 0 {
                        Text("\(playbook.evidenceCount) receipts")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(isSelected ? Color.accentColor.opacity(0.14) : LavaniaTheme.cardBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(
                        isSelected ? Color.accentColor.opacity(0.45) : LavaniaTheme.cardBorder,
                        lineWidth: 1
                    )
            )
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var detailEditorPane: some View {
        if let playbook = selectedPlaybook {
            ScrollView {
                VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                    playbookHeaderCard(playbook)
                    playbookEditorCard(playbook)
                    playbookMetadataCard(playbook)
                }
                .padding(LavaniaTheme.pagePadding)
            }
        } else {
            VStack(spacing: 12) {
                Image(systemName: "book.closed")
                    .font(.system(size: 38, weight: .light))
                    .foregroundStyle(.secondary)
                Text("Select a Playbook")
                    .font(.title3.weight(.semibold))
                Text("Choose a workflow on the left to inspect triggers and steps, toggle MCP availability, or export a privacy-redacted `.lavania-playbook.json` file.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(LavaniaTheme.pagePadding)
        }
    }

    private func playbookHeaderCard(_ playbook: PlaybookItem) -> some View {
        SurfaceCard(
            title: playbook.title.isEmpty ? "Untitled Playbook" : playbook.title,
            subtitle: "ID: \(playbook.id) · Updated \(playbook.updatedAt)",
            systemImage: "book.pages"
        ) {
            HStack(spacing: 12) {
                Toggle(isOn: Binding(
                    get: { playbook.enabled },
                    set: { newValue in
                        Task {
                            await appState.togglePlaybook(id: playbook.id, enabled: newValue)
                        }
                    }
                )) {
                    Text(playbook.enabled ? "Enabled for MCP Agents" : "Disabled for MCP Agents")
                        .font(.caption.weight(.semibold))
                }
                .toggleStyle(.switch)
                .disabled(appState.isBusyAction)

                Button {
                    Task {
                        await exportShareablePlaybook(playbook)
                    }
                } label: {
                    Label("Export Shareable Playbook", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        } content: {
            HStack(spacing: 8) {
                PillTag(text: playbook.sourceKind.capitalized, tint: sourceKindTint(playbook.sourceKind))
                PillTag(
                    text: "\(playbook.evidenceCount) evidence items",
                    systemImage: "doc.text.magnifyingglass",
                    tint: .secondary
                )
                PillTag(
                    text: "\(playbook.steps.count) steps",
                    systemImage: "list.number",
                    tint: .secondary
                )
                if !playbook.tools.isEmpty {
                    PillTag(
                        text: "\(playbook.tools.count) tools",
                        systemImage: "wrench.and.screwdriver",
                        tint: .secondary
                    )
                }
            }
        }
    }

    private func playbookEditorCard(_ playbook: PlaybookItem) -> some View {
        SurfaceCard(
            title: "Playbook Definition",
            subtitle: "Edit title, description, triggers (one per line), and ordered steps (one per line)",
            systemImage: "slider.horizontal.3"
        ) {
            HStack(spacing: 8) {
                if hasUnsavedChanges {
                    PillTag(text: "Unsaved Changes", tint: .orange)
                }

                Button("Revert") {
                    loadDraft(from: playbook)
                }
                .buttonStyle(.bordered)
                .disabled(!hasUnsavedChanges || appState.isBusyAction)

                Button {
                    saveDraft(for: playbook)
                } label: {
                    Label("Save Changes", systemImage: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!hasUnsavedChanges || draftTitle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isBusyAction)
            }
        } content: {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Title")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextField("Playbook title", text: $draftTitle)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: draftTitle) { _, _ in
                            hasUnsavedChanges = true
                        }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Description")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextEditor(text: $draftDescription)
                        .font(.body)
                        .frame(minHeight: 68, maxHeight: 110)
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
                        .onChange(of: draftDescription) { _, _ in
                            hasUnsavedChanges = true
                        }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Triggers (one per line)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextEditor(text: $draftTriggersText)
                        .font(.system(.callout, design: .monospaced))
                        .frame(minHeight: 74, maxHeight: 130)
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
                        .onChange(of: draftTriggersText) { _, _ in
                            hasUnsavedChanges = true
                        }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Steps (one per line)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextEditor(text: $draftStepsText)
                        .font(.system(.callout, design: .monospaced))
                        .frame(minHeight: 110, maxHeight: 220)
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
                        .onChange(of: draftStepsText) { _, _ in
                            hasUnsavedChanges = true
                        }
                }
            }
        }
    }

    private func playbookMetadataCard(_ playbook: PlaybookItem) -> some View {
        SurfaceCard(
            title: "Tools, Output & Troubleshooting",
            subtitle: "Additional runtime context shared with connected MCP coding agents",
            systemImage: "wrench.and.screwdriver"
        ) {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Tools")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    if playbook.tools.isEmpty {
                        Text("No specific tools declared.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(Array(playbook.tools.enumerated()), id: \.offset) { _, tool in
                                    PillTag(text: tool, systemImage: "terminal", tint: .accentColor)
                                }
                            }
                        }
                    }
                }

                if let expected = nonEmpty(playbook.expectedOutput) {
                    Divider()
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Expected Output")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(expected)
                            .font(.subheadline)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    }
                }

                if !playbook.troubleshooting.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Troubleshooting Notes")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(Array(playbook.troubleshooting.enumerated()), id: \.offset) { _, tip in
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "wrench")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                                    .padding(.top, 2)
                                Text(tip)
                                    .font(.caption)
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Actions & Draft Sync

    private func syncSelectionAndDraft() {
        if let current = selectedPlaybook {
            if selectedPlaybookId != current.id {
                selectedPlaybookId = current.id
            }
            if !hasUnsavedChanges {
                loadDraft(from: current)
            }
        } else {
            selectedPlaybookId = nil
            loadDraft(from: nil)
        }
    }

    private func loadDraft(from playbook: PlaybookItem?) {
        guard let playbook else {
            draftTitle = ""
            draftDescription = ""
            draftTriggersText = ""
            draftStepsText = ""
            hasUnsavedChanges = false
            return
        }
        draftTitle = playbook.title
        draftDescription = playbook.description
        draftTriggersText = playbook.triggers.joined(separator: "\n")
        draftStepsText = playbook.steps.joined(separator: "\n")
        hasUnsavedChanges = false
    }

    private func saveDraft(for playbook: PlaybookItem) {
        let title = draftTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        let description = draftDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        let triggers = parseLines(draftTriggersText)
        let steps = parseLines(draftStepsText)

        Task {
            await appState.updatePlaybook(
                id: playbook.id,
                title: title,
                description: description,
                triggers: triggers,
                steps: steps
            )
            hasUnsavedChanges = false
            feedbackToast = PlaybookToast(
                title: "Playbook Saved",
                detail: "Updated '\(title)' and synced changes for local MCP agents.",
                categories: [],
                isError: false,
                exportedFilePath: nil
            )
        }
    }

    private func exportShareablePlaybook(_ playbook: PlaybookItem) async {
        guard let exportPayload = await appState.exportPlaybook(id: playbook.id) else {
            feedbackToast = PlaybookToast(
                title: "Playbook Export Failed",
                detail: appState.errorBanner ?? "Unable to generate a redacted shareable playbook.",
                categories: [],
                isError: true,
                exportedFilePath: nil
            )
            return
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.keyEncodingStrategy = .convertToSnakeCase

        let encodedData: Data
        do {
            encodedData = try encoder.encode(exportPayload.playbook)
        } catch {
            feedbackToast = PlaybookToast(
                title: "Playbook Serialization Failed",
                detail: error.localizedDescription,
                categories: [],
                isError: true,
                exportedFilePath: nil
            )
            return
        }

        let panel = NSSavePanel()
        panel.title = "Export Shareable Playbook"
        panel.message = "Personal data, local paths, and secrets have been stripped before export."
        panel.canCreateDirectories = true
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "\(sanitizedSlug(playbook.title)).lavania-playbook.json"

        let response = panel.runModal()
        guard response == .OK, let destinationURL = panel.url else {
            return
        }

        do {
            try encodedData.write(to: destinationURL, options: .atomic)
            let report = exportPayload.redactionReport
            let safetyLabel = report.safeToShare ? "Verified safe to share" : "Review before sharing"
            let summaryDetail = "\(safetyLabel): \(report.redactedCount) personal/secret item(s) stripped before saving to \(destinationURL.lastPathComponent)."
            feedbackToast = PlaybookToast(
                title: "Exported Redacted Playbook",
                detail: summaryDetail,
                categories: report.categories,
                isError: false,
                exportedFilePath: destinationURL.path
            )
        } catch {
            feedbackToast = PlaybookToast(
                title: "Could Not Write Playbook File",
                detail: error.localizedDescription,
                categories: [],
                isError: true,
                exportedFilePath: nil
            )
        }
    }

    private func importPlaybookFromDisk() {
        let panel = NSOpenPanel()
        panel.title = "Import Shareable Playbook"
        panel.message = "Select a .lavania-playbook.json file. Lavania validates schema version 1 and scans for leaked secrets before import."
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]

        let response = panel.runModal()
        guard response == .OK, let fileURL = panel.url else {
            return
        }

        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            feedbackToast = PlaybookToast(
                title: "Unable to Read Playbook File",
                detail: error.localizedDescription,
                categories: [],
                isError: true,
                exportedFilePath: nil
            )
            return
        }

        Task {
            if let imported = await appState.importPlaybook(jsonData: data) {
                selectedFilter = .all
                selectedPlaybookId = imported.playbook.id
                loadDraft(from: imported.playbook)
                let report = imported.redactionReport
                feedbackToast = PlaybookToast(
                    title: "Imported '\(imported.playbook.title)'",
                    detail: "Playbook validated, enabled for local MCP agents, and checked by L0 privacy scan (\(report.redactedCount) sanitized item(s)).",
                    categories: report.categories,
                    isError: false,
                    exportedFilePath: nil
                )
            } else {
                feedbackToast = PlaybookToast(
                    title: "Playbook Import Rejected",
                    detail: appState.errorBanner ?? "The selected playbook failed schema validation or contained unredacted secrets.",
                    categories: [],
                    isError: true,
                    exportedFilePath: nil
                )
            }
        }
    }

    private func parseLines(_ text: String) -> [String] {
        text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private func sanitizedSlug(_ title: String) -> String {
        let lowered = title.lowercased()
        let allowed = lowered.map { char -> Character in
            if char.isLetter || char.isNumber {
                return char
            }
            return "-"
        }
        let collapsed = String(allowed)
            .split(separator: "-")
            .joined(separator: "-")
        return collapsed.isEmpty ? "lavania-workflow" : collapsed
    }

    private func sourceKindTint(_ kind: String) -> Color {
        switch kind.lowercased() {
        case "observed":
            return .accentColor
        case "imported":
            return .green
        case "case":
            return .orange
        default:
            return .secondary
        }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
