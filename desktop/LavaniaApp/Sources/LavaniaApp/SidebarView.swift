import AppKit
import LavaniaAppCore
import SwiftUI

private struct SidebarVisualEffectView: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .sidebar
        view.blendingMode = .behindWindow
        view.state = .followsWindowActiveState
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = .sidebar
        nsView.blendingMode = .behindWindow
        nsView.state = .followsWindowActiveState
    }
}

struct SidebarView: View {
    @Bindable var appState: AppState
    @State private var hoveredSection: DesktopSection?

    private let workspaceSections: [DesktopSection] = [.ask, .brief, .playbooks, .constellation, .overview]
    private let dataAndProtectionSections: [DesktopSection] = [.sources, .privacy, .hardware, .agents]
    private let systemSections: [DesktopSection] = [.permissions, .licenses]

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    sectionGroup(title: "Workspace", sections: workspaceSections)
                    sectionGroup(title: "Data & Protection", sections: dataAndProtectionSections)
                    sectionGroup(title: "System", sections: systemSections)
                }
                .padding(.horizontal, 10)
                .padding(.top, 14)
                .padding(.bottom, 12)
            }

            Divider()

            sidebarFooter
        }
        .background(SidebarVisualEffectView().ignoresSafeArea())
    }

    private func sectionGroup(title: String, sections: [DesktopSection]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 10)
                .padding(.bottom, 4)

            ForEach(sections) { section in
                sidebarRow(for: section)
            }
        }
    }

    private func sidebarRow(for section: DesktopSection) -> some View {
        let isSelected = appState.selectedSection == section
        let isHovered = hoveredSection == section

        return Button {
            appState.selectedSection = section
        } label: {
            HStack(spacing: 8) {
                Image(systemName: section.systemImage)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    .frame(width: 18, alignment: .center)

                Text(section.title)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                    .foregroundStyle(isSelected ? Color.primary : Color.primary.opacity(0.88))
                    .lineLimit(1)

                Spacer(minLength: 4)

                if section == .agents && !appState.pendingKnocks.isEmpty {
                    Text("\(appState.pendingKnocks.count)")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.orange))
                } else if let dotLevel = indicatorLevel(for: section) {
                    StatusDot(level: dotLevel, size: 7)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(
                        isSelected
                            ? Color.primary.opacity(0.11)
                            : (isHovered ? Color.primary.opacity(0.05) : Color.clear)
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            if hovering {
                hoveredSection = section
            } else if hoveredSection == section {
                hoveredSection = nil
            }
        }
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
