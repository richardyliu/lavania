import AppKit
import LavaniaAppCore
import SwiftUI
import UniformTypeIdentifiers

struct SourcesView: View {
    @Bindable var appState: AppState
    @State private var lastActionSummary: String?

    private static let calendarSettingsURL = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Calendars"
    )!

    private let summaryColumns = [
        GridItem(.adaptive(minimum: 200, maximum: 320), spacing: 14)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Data Sources",
                    subtitle: "Connect local Obsidian vaults, Notion exports, folders, Apple Calendar, Apple Health, local audio, and iOS Companion"
                ) {
                    Button {
                        Task {
                            await appState.loadDataSources()
                            await appState.loadAudioState()
                        }
                    } label: {
                        Label("Refresh Sources", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(!appState.daemonReachable || appState.isBusyAction)
                }

                if appState.daemonReachable {
                    if let sources = appState.dataSources {
                        summaryGrid(sources: sources)

                        if let lastActionSummary, !lastActionSummary.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                                Text(lastActionSummary)
                                    .font(.caption)
                                    .foregroundStyle(.primary)
                                Spacer()
                                Button {
                                    self.lastActionSummary = nil
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.caption2)
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(Color.green.opacity(0.12))
                            )
                        }

                        obsidianCard(vaults: sources.obsidianVaults)
                        notionCard(sources: sources)
                        localFolderCard(totalImportedDocs: sources.totalImportedDocs)
                        localAudioCard
                        calendarCard(sources: sources)
                        healthCard(healthEventsCount: sources.healthEventsCount)
                        iosCompanionCard(sources: sources)
                    } else {
                        SurfaceCard {
                            HStack(spacing: 10) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("Loading local data sources...")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 8)
                        }
                    }
                } else {
                    OfflineDaemonCard(
                        title: "Data Sources Unavailable Offline",
                        message: "Start the local Lavania daemon on \(appState.baseURL.absoluteString) to discover Obsidian vaults, import Markdown folders, or sync Apple Calendar locally.",
                        isBusy: appState.isBusyAction,
                        onStartDaemon: {
                            Task { await appState.startLocalDaemon() }
                        },
                        onRetry: {
                            Task {
                                await appState.refreshAll()
                                if appState.daemonReachable {
                                    await appState.loadDataSources()
                                    await appState.loadAudioState()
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
                await appState.loadDataSources()
                await appState.loadAudioState()
            }
        }
    }

    // MARK: - Summary Metrics

    private func summaryGrid(sources: DataSourcesPayload) -> some View {
        LazyVGrid(columns: summaryColumns, spacing: 14) {
            MetricTile(
                title: "Imported Documents",
                value: "\(sources.totalImportedDocs)",
                detail: "\(sources.obsidianVaults.count) Obsidian vault(s) discovered",
                systemImage: "doc.on.doc",
                statusLevel: sources.totalImportedDocs > 0 ? .active : .neutral
            )

            MetricTile(
                title: "Apple Calendar",
                value: "\(sources.calendarEventsCount)",
                detail: "Permission: \(calendarPermissionLabel(sources.calendarPermission))",
                systemImage: "calendar",
                statusLevel: calendarPermissionLevel(sources.calendarPermission)
            )

            MetricTile(
                title: "Apple Health",
                value: "\(sources.healthEventsCount)",
                detail: "On-device metrics indexed",
                systemImage: "heart.text.square",
                statusLevel: sources.healthEventsCount > 0 ? .active : .neutral
            )

            MetricTile(
                title: "iOS Companion",
                value: sources.iosCompanionConnected ? "Connected" : "Idle",
                detail: "\(sources.iosCompanionEventsCount) synced events",
                systemImage: "iphone",
                statusLevel: sources.iosCompanionConnected ? .active : .neutral
            )
        }
    }

    // MARK: - Source Cards

    private func obsidianCard(vaults: [ObsidianVaultInfo]) -> some View {
        SurfaceCard(
            title: "Obsidian Vaults",
            subtitle: "Auto-discovered local vaults with one-click incremental Markdown indexing",
            systemImage: "book.closed.fill"
        ) {
            Button {
                chooseFolderAndImport(
                    title: "Choose Obsidian Vault Folder",
                    message: "Select an Obsidian vault directory to import its Markdown notes into your local Personal Database.",
                    sourceKind: "obsidian"
                )
            } label: {
                Label("Choose Vault Folder", systemImage: "folder.badge.plus")
            }
            .buttonStyle(.bordered)
            .disabled(appState.isBusyAction)
        } content: {
            if vaults.isEmpty {
                Text("No Obsidian vaults were auto-detected on this Mac. Click Choose Vault Folder to import any local vault directory.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 10) {
                    ForEach(Array(vaults.enumerated()), id: \.offset) { _, vault in
                        HStack(alignment: .center, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 8) {
                                    Text(vault.name)
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    PillTag(
                                        text: "\(vault.markdownFiles) Markdown files",
                                        systemImage: "doc.text",
                                        tint: .accentColor
                                    )
                                    StatusBadge(
                                        text: vault.imported ? "Imported" : "Ready",
                                        level: vault.imported ? .active : .neutral
                                    )
                                }
                                Text(vault.path)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                            }

                            Spacer(minLength: 8)

                            Button {
                                Task {
                                    await appState.importSourceFolder(path: vault.path, sourceKind: "obsidian")
                                    lastActionSummary = "Imported Obsidian vault '\(vault.name)'."
                                }
                            } label: {
                                Label(
                                    vault.imported ? "Re-import Vault" : "Import Vault",
                                    systemImage: "tray.and.arrow.down"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(appState.isBusyAction)
                        }
                        .padding(12)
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
    }

    private func notionCard(sources: DataSourcesPayload) -> some View {
        SurfaceCard(
            title: "Notion Markdown Export",
            subtitle: "Import unzipped Notion Markdown & CSV workspace exports strictly on-device",
            systemImage: "doc.richtext"
        ) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: sources.notionDetected ? "Notion Detected" : "Manual Export",
                    level: sources.notionDetected ? .active : .neutral
                )
                Button {
                    chooseFolderAndImport(
                        title: "Choose Notion Export Folder",
                        message: "Select the unzipped folder exported from Notion (Settings > Export all workspace content > Markdown & CSV).",
                        sourceKind: "notion"
                    )
                } label: {
                    Label("Choose Export Folder", systemImage: "folder")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(label: "Imported Notion Documents", value: "\(sources.notionImportCount)")
                Text("In Notion, export your workspace as Markdown & CSV, unzip the archive locally, and choose the extracted directory above so Ask Lavania can ground answers in your notes.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func localFolderCard(totalImportedDocs: Int) -> some View {
        SurfaceCard(
            title: "Local Folder",
            subtitle: "Index Markdown, plain text, or project documentation folders into your local knowledge base",
            systemImage: "folder.fill"
        ) {
            Button {
                chooseFolderAndImport(
                    title: "Choose Local Folder",
                    message: "Select any local directory of Markdown or text notes to index into ~/.lavania.",
                    sourceKind: "folder"
                )
            } label: {
                Label("Choose Folder", systemImage: "folder.badge.plus")
            }
            .buttonStyle(.borderedProminent)
            .disabled(appState.isBusyAction)
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(label: "Total Imported Documents", value: "\(totalImportedDocs)")
                Text("Imported documents remain stored locally with 0600 permissions and are never uploaded raw to cloud providers.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Wave 3: Opt-In Local Audio & Meetings

    private var localAudioCard: some View {
        SurfaceCard(
            title: "Local Audio & Meetings (Opt-In)",
            subtitle: "Strictly on-device speech transcription via Apple SpeechAnalyzer or sherpa-onnx + Silero VAD",
            systemImage: "waveform"
        ) {
            HStack(spacing: 8) {
                if let audio = appState.audioStatus {
                    StatusBadge(
                        text: audio.enabled ? "Enabled" : "Opt-In Off",
                        level: audio.enabled ? .active : .neutral,
                        systemImage: audio.enabled ? "mic.fill" : "mic.slash"
                    )
                }

                Button {
                    chooseAudioFileAndImport()
                } label: {
                    Label("Import Audio File", systemImage: "waveform.badge.plus")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        } content: {
            if let audio = appState.audioStatus {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Enable Local Audio & Meeting Capture")
                                .font(.subheadline.weight(.medium))
                            Text("Zero microphone or system audio access until explicitly enabled. All transcripts pass L0 secret scrubbing locally.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle(
                            "Enable Local Audio & Meeting Capture",
                            isOn: Binding(
                                get: { audio.enabled },
                                set: { newValue in
                                    Task {
                                        await appState.toggleAudio(enabled: newValue)
                                        lastActionSummary = newValue
                                            ? "Enabled local audio transcription (\(audioEngineDisplayName(audio.activeEngine)))."
                                            : "Disabled local audio transcription."
                                    }
                                }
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

                    HStack(spacing: 8) {
                        PillTag(
                            text: "Engine: \(audioEngineDisplayName(audio.activeEngine))",
                            systemImage: "cpu",
                            tint: .accentColor
                        )
                        PillTag(
                            text: audio.vadEnabled ? "Silero VAD Active" : "VAD Off",
                            systemImage: "waveform.path.ecg",
                            tint: audio.vadEnabled ? .green : .secondary
                        )
                        PillTag(
                            text: "\(audio.transcriptCount) Transcripts",
                            systemImage: "text.quote",
                            tint: .purple
                        )
                        PillTag(
                            text: formatDuration(audio.totalDurationSeconds),
                            systemImage: "clock",
                            tint: .secondary
                        )
                        Spacer()
                    }

                    VStack(spacing: 6) {
                        KeyValueRow(
                            label: "Recommended Local ASR Model",
                            value: audio.recommendedModel.isEmpty ? "Apple SpeechAnalyzer / SenseVoice-Small" : audio.recommendedModel,
                            monospaced: true
                        )
                        if !audio.availableEngines.isEmpty {
                            Divider()
                            KeyValueRow(
                                label: "Available Local Engines",
                                value: audio.availableEngines.map(audioEngineDisplayName).joined(separator: ", ")
                            )
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Recent Audio Transcripts")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("\(appState.audioTranscripts.count) shown")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if appState.audioTranscripts.isEmpty {
                            Text("No local audio transcripts stored yet. Click Import Audio File (.wav, .m4a, .mp3) to transcribe an offline recording locally.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 4)
                        } else {
                            VStack(spacing: 8) {
                                ForEach(appState.audioTranscripts) { transcript in
                                    audioTranscriptRow(transcript)
                                }
                            }
                        }
                    }
                }
            } else {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading local audio engine status...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }
        }
    }

    private func audioTranscriptRow(_ transcript: AudioTranscriptDTO) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                Text(transcript.title.isEmpty ? "Audio Recording" : transcript.title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                PillTag(text: transcript.speaker, systemImage: "person.wave.2", tint: .purple)
                PillTag(text: audioEngineDisplayName(transcript.engine), tint: .secondary)
                PillTag(text: formatDuration(transcript.durationSeconds), tint: .secondary)

                Spacer(minLength: 6)

                Button(role: .destructive) {
                    Task {
                        await appState.deleteAudioTranscript(id: transcript.id)
                        lastActionSummary = "Deleted audio transcript '\(transcript.title.isEmpty ? transcript.id : transcript.title)'."
                    }
                } label: {
                    Image(systemName: "trash")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .tint(.red)
                .disabled(appState.isBusyAction)
                .help("Delete this audio transcript immediately")
            }

            Text(transcript.transcriptText)
                .font(.caption)
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .lineLimit(3)

            HStack(spacing: 10) {
                Text(transcript.startedAt)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text("Source: \(transcript.sourceKind.replacingOccurrences(of: "_", with: " "))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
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

    private func chooseAudioFileAndImport() {
        let panel = NSOpenPanel()
        panel.title = "Import Local Audio Recording"
        panel.message = "Select a local .wav, .m4a, or .mp3 recording to transcribe offline and store in your local Lavania database."
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [
            .wav,
            .mpeg4Audio,
            .mp3,
            .audio
        ]

        let response = panel.runModal()
        guard response == .OK, let fileURL = panel.url else {
            return
        }

        let title = fileURL.deletingPathExtension().lastPathComponent
        let path = fileURL.path
        Task {
            if let result = await appState.importAudioFile(
                filePath: path,
                title: title,
                sourceKind: "file_import"
            ) {
                lastActionSummary = "Transcribed '\(title)' (\(result.insertedCount) segment(s) via \(audioEngineDisplayName(result.engine)))."
            }
        }
    }

    private func audioEngineDisplayName(_ engine: String) -> String {
        switch engine.lowercased() {
        case "apple_speech":
            return "Apple SpeechAnalyzer"
        case "sherpa_onnx":
            return "sherpa-onnx"
        case "mock":
            return "Mock Local ASR"
        case "auto":
            return "Auto (Local)"
        default:
            return engine.isEmpty ? "Local ASR" : engine
        }
    }

    private func formatDuration(_ seconds: Double) -> String {
        let total = Int(max(0, seconds.rounded()))
        let minutes = total / 60
        let remainder = total % 60
        if minutes >= 60 {
            let hours = minutes / 60
            let mins = minutes % 60
            return "\(hours)h \(mins)m"
        }
        if minutes > 0 {
            return "\(minutes)m \(remainder)s"
        }
        return "\(remainder)s"
    }

    private func calendarCard(sources: DataSourcesPayload) -> some View {
        SurfaceCard(
            title: "Apple Calendar",
            subtitle: "Read-only local EventKit sync for Daily Brief context and cross-domain Ask Lavania queries",
            systemImage: "calendar"
        ) {
            HStack(spacing: 8) {
                StatusBadge(
                    text: calendarPermissionLabel(sources.calendarPermission),
                    level: calendarPermissionLevel(sources.calendarPermission)
                )

                if sources.calendarPermission.lowercased() != "authorized" {
                    Button {
                        NSWorkspace.shared.open(Self.calendarSettingsURL)
                    } label: {
                        Label("Calendar Settings", systemImage: "gearshape")
                    }
                    .buttonStyle(.bordered)
                }

                Button {
                    Task {
                        await appState.syncCalendar(daysBack: 30, daysForward: 14)
                        lastActionSummary = "Synchronized Apple Calendar events (past 30 days through next 14 days)."
                    }
                } label: {
                    Label("Sync Now", systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.borderedProminent)
                .disabled(appState.isBusyAction)
            }
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(label: "Permission Status", value: calendarPermissionLabel(sources.calendarPermission))
                Divider()
                KeyValueRow(label: "Synced Events", value: "\(sources.calendarEventsCount)")
                Divider()
                KeyValueRow(
                    label: "Last Synced",
                    value: nonEmpty(sources.calendarLastSyncedAt) ?? "Not synced yet"
                )
                Text("Event notes and locations pass L0 secret scrubbing locally before FTS5 indexing. Lavania never creates, edits, or deletes calendar events.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
            }
        }
    }

    private func healthCard(healthEventsCount: Int) -> some View {
        SurfaceCard(
            title: "Apple Health",
            subtitle: "Correlate sleep, activity, and weight trends with calendar travel and work intensity locally",
            systemImage: "heart.fill"
        ) {
            StatusBadge(
                text: healthEventsCount > 0 ? "\(healthEventsCount) Metrics" : "Not Imported",
                level: healthEventsCount > 0 ? .active : .neutral
            )
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(label: "Synced Health Metrics", value: "\(healthEventsCount)")
                Divider()
                Text("How to import Apple Health data locally:")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("1. On iPhone, open the Health app, tap your profile picture, and choose Export All Health Data.\n2. AirDrop or copy export.zip to your Mac and unzip it.\n3. Import the unzipped folder locally using Lavania's health importer (`lavania health import <export.xml>`) or via iOS Companion.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func iosCompanionCard(sources: DataSourcesPayload) -> some View {
        SurfaceCard(
            title: "iOS Companion",
            subtitle: "Local-first mobile context relay for on-the-go health, notes, and voice capture",
            systemImage: "iphone.radiowaves.left.and.right"
        ) {
            StatusBadge(
                text: sources.iosCompanionConnected ? "Connected" : "Not Connected",
                level: sources.iosCompanionConnected ? .active : .neutral
            )
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(
                    label: "Connection Status",
                    value: sources.iosCompanionConnected ? "Paired and Reachable" : "Waiting for Local Pairing"
                )
                Divider()
                KeyValueRow(label: "Synced Companion Events", value: "\(sources.iosCompanionEventsCount)")
                Text("Companion sync runs directly to your Mac's local daemon without routing raw personal telemetry through third-party cloud relays.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
            }
        }
    }

    // MARK: - Helpers

    private func chooseFolderAndImport(title: String, message: String, sourceKind: String) {
        let panel = NSOpenPanel()
        panel.title = title
        panel.message = message
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false

        let response = panel.runModal()
        guard response == .OK, let folderURL = panel.url else {
            return
        }

        let path = folderURL.path
        Task {
            await appState.importSourceFolder(path: path, sourceKind: sourceKind)
            lastActionSummary = "Imported \(sourceKind.capitalized) folder from \(folderURL.lastPathComponent)."
        }
    }

    private func calendarPermissionLabel(_ status: String) -> String {
        switch status.lowercased() {
        case "authorized", "full_access":
            return "Authorized"
        case "denied":
            return "Denied"
        case "restricted":
            return "Restricted"
        case "not_determined":
            return "Not Requested"
        default:
            return status.isEmpty ? "Unknown" : status.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    private func calendarPermissionLevel(_ status: String) -> LavaniaStatusLevel {
        switch status.lowercased() {
        case "authorized", "full_access":
            return .active
        case "denied":
            return .offline
        case "restricted", "not_determined":
            return .warning
        default:
            return .neutral
        }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
