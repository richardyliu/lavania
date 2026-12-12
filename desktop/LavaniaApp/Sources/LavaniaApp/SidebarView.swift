import LavaniaAppCore
import SwiftUI

struct SidebarView: View {
    @Bindable var appState: AppState

    private let workspaceSections: [DesktopSection] = [.ask, .brief, .playbooks, .constellation, .overview]
    private let dataAndProtectionSections: [DesktopSection] = [.sources, .privacy, .hardware, .agents]
    private let systemSections: [DesktopSection] = [.permissions, .licenses]

    private var selectionBinding: Binding<DesktopSection?> {
        Binding(
            get: { appState.selectedSection },
            set: { newValue in
                if let newValue {
                    appState.selectedSection = newValue
                }
            }
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            List(selection: selectionBinding) {
                Section("Workspace") {
                    ForEach(workspaceSections) { section in
                        sidebarRow(for: section)
                    }
                }

                Section("Data & Protection") {
                    ForEach(dataAndProtectionSections) { section in
                        sidebarRow(for: section)
                    }
                }

                Section("System") {
                    ForEach(systemSections) { section in
                        sidebarRow(for: section)
                    }
                }
            }
            .listStyle(.sidebar)

            Divider()

            sidebarFooter
        }
    }

    private func sidebarRow(for section: DesktopSection) -> some View {
        HStack(spacing: 8) {
            Label(section.title, systemImage: section.systemImage)
            Spacer(minLength: 4)
            if let dotLevel = indicatorLevel(for: section) {
                StatusDot(level: dotLevel, size: 7)
            }
        }
        .tag(section)
    }

    private func indicatorLevel(for section: DesktopSection) -> LavaniaStatusLevel? {
        guard let overview = appState.overview, appState.daemonReachable else {
            return section == .overview ? .offline : nil
        }
        switch section {
        case .overview:
            return LavaniaTheme.statusLevel(daemonReachable: appState.daemonReachable, overview: overview)
        case .privacy:
            return overview.privacy.failClosed ? .active : .offline
        case .hardware:
            if overview.edge.running {
                return overview.edge.healthy ? .active : .warning
            }
            return nil
        case .permissions:
            let allReady = overview.permissions.accessibility && overview.permissions.screenRecording
            return allReady ? .active : .warning
        case .sources:
            if let sources = appState.dataSources {
                if sources.calendarPermission.lowercased() == "denied" {
                    return .warning
                }
                if sources.totalImportedDocs > 0 || sources.calendarEventsCount > 0 {
                    return .active
                }
            }
            return nil
        case .ask, .brief, .playbooks, .constellation, .agents, .licenses:
            return nil
        }
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                StatusDot(
                    level: LavaniaTheme.statusLevel(
                        daemonReachable: appState.daemonReachable,
                        overview: appState.overview
                    ),
                    size: 8
                )
                Text(
                    LavaniaTheme.statusLabel(
                        daemonReachable: appState.daemonReachable,
                        overview: appState.overview
                    )
                )
                .font(.caption.weight(.semibold))
                Spacer()
                if let pid = appState.overview?.daemonPid, appState.daemonReachable {
                    Text("PID \(pid)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            Text(appState.baseURL.absoluteString)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}
