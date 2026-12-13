import AppKit
import LavaniaAppCore
import SwiftUI

@main
struct LavaniaDesktopApp: App {
    @State private var appState = AppState()

    var body: some Scene {
        WindowGroup("Lavania", id: "main") {
            MainWindowView(appState: appState)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .defaultSize(width: 1180, height: 760)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About Lavania & Licenses") {
                    appState.selectedSection = .licenses
                }
            }

            CommandMenu("Runtime") {
                Button("Ask Lavania") {
                    appState.selectedSection = .ask
                }
                .keyboardShortcut("k", modifiers: [.command])

                Button("Daily Brief") {
                    appState.selectedSection = .brief
                }
                .keyboardShortcut("b", modifiers: [.command])

                Divider()

                Button("Refresh Now") {
                    Task {
                        await appState.refreshAll()
                    }
                }
                .keyboardShortcut("r", modifiers: [.command])

                Button(appState.overview?.capturePaused == true ? "Resume Capture" : "Pause Capture") {
                    Task {
                        await appState.toggleCapturePause()
                    }
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
                .disabled(!appState.daemonReachable || appState.isBusyAction)

                Button("Build Personal Model") {
                    Task {
                        await appState.triggerModelBuild()
                    }
                }
                .keyboardShortcut("b", modifiers: [.command, .shift])
                .disabled(!appState.daemonReachable || appState.isBusyAction)

                Divider()

                ForEach(Array(DesktopSection.allCases.enumerated()), id: \.element.id) { index, section in
                    if index < 9 {
                        Button(section.title) {
                            appState.selectedSection = section
                        }
                        .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: [.command])
                    } else {
                        Button(section.title) {
                            appState.selectedSection = section
                        }
                    }
                }
            }
        }

        MenuBarExtra {
            MenuBarView(appState: appState)
        } label: {
            if !appState.pendingKnocks.isEmpty {
                HStack(spacing: 4) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .symbolRenderingMode(.palette)
                        .foregroundStyle(.black, .orange)
                    Text("\(appState.pendingKnocks.count)")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(.orange)
                }
                .accessibilityLabel(
                    "Lavania: \(appState.pendingKnocks.count) pending agent knock request\(appState.pendingKnocks.count == 1 ? "" : "s")"
                )
            } else {
                Label("Lavania", systemImage: menuBarSymbolName)
            }
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarSymbolName: String {
        switch LavaniaTheme.statusLevel(daemonReachable: appState.daemonReachable, overview: appState.overview) {
        case .active:
            return "circle.hexagongrid.fill"
        case .warning:
            return "pause.circle.fill"
        case .offline:
            return "exclamationmark.triangle.fill"
        case .neutral:
            return "circle.hexagongrid"
        }
    }
}

private struct MainWindowView: View {
    @Bindable var appState: AppState

    var body: some View {
        NavigationSplitView {
            SidebarView(appState: appState)
                .navigationSplitViewColumnWidth(min: 210, ideal: 235, max: 280)
        } detail: {
            VStack(spacing: 0) {
                if appState.errorBanner != nil || appState.infoBanner != nil {
                    BannerStrip(
                        errorBanner: appState.errorBanner,
                        infoBanner: appState.infoBanner,
                        onDismiss: { appState.dismissBanners() }
                    )
                }

                detailContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(LavaniaTheme.subtleSurface)
            .toolbar {
                ToolbarItemGroup(placement: .automatic) {
                    if !appState.pendingKnocks.isEmpty {
                        Button {
                            appState.selectedSection = .agents
                        } label: {
                            StatusBadge(
                                text: "\(appState.pendingKnocks.count) Pending Knock\(appState.pendingKnocks.count == 1 ? "" : "s")",
                                level: .warning,
                                systemImage: "exclamationmark.shield.fill"
                            )
                        }
                        .buttonStyle(.plain)
                        .help("Review pending visitor agent knock requests")
                    }

                    StatusBadge(
                        text: LavaniaTheme.statusLabel(
                            daemonReachable: appState.daemonReachable,
                            overview: appState.overview
                        ),
                        level: LavaniaTheme.statusLevel(
                            daemonReachable: appState.daemonReachable,
                            overview: appState.overview
                        )
                    )

                    if appState.daemonReachable {
                        Button {
                            Task {
                                await appState.toggleCapturePause()
                            }
                        } label: {
                            Label(
                                appState.overview?.capturePaused == true ? "Resume" : "Pause",
                                systemImage: appState.overview?.capturePaused == true ? "play.fill" : "pause.fill"
                            )
                        }
                        .disabled(appState.isBusyAction)
                        .help(appState.overview?.capturePaused == true ? "Resume local capture" : "Pause local capture")
                    }

                    Button {
                        Task {
                            await appState.refreshAll()
                        }
                    } label: {
                        if appState.isLoading {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                    }
                    .disabled(appState.isLoading)
                    .help("Refresh daemon, edge sidecar, and privacy status")
                }
            }
        }
        .task {
            appState.startPolling(intervalSeconds: 3)
            await appState.refreshAll()
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch appState.selectedSection {
        case .ask:
            AskLavaniaView(appState: appState)
        case .brief:
            BriefView(appState: appState)
        case .playbooks:
            PlaybooksView(appState: appState)
        case .constellation:
            ConstellationView(appState: appState)
        case .overview:
            OverviewView(appState: appState)
        case .sources:
            SourcesView(appState: appState)
        case .privacy:
            PrivacyFirewallView(appState: appState)
        case .hardware:
            HardwareEdgeView(appState: appState)
        case .agents:
            AgentsMCPView(appState: appState)
        case .permissions:
            PermissionsView(appState: appState)
        case .licenses:
            LicensesView()
        }
    }
}

private struct BannerStrip: View {
    let errorBanner: String?
    let infoBanner: String?
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            if let errorBanner, !errorBanner.isEmpty {
                bannerRow(
                    message: errorBanner,
                    systemImage: "exclamationmark.octagon.fill",
                    tint: .red
                )
            }
            if let infoBanner, !infoBanner.isEmpty {
                bannerRow(
                    message: infoBanner,
                    systemImage: "info.circle.fill",
                    tint: .accentColor
                )
            }
        }
    }

    private func bannerRow(message: String, systemImage: String, tint: Color) -> some View {
        HStack(spacing: 10) {
            Image(systemName: systemImage)
                .foregroundStyle(tint)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .lineLimit(3)
            Spacer(minLength: 8)
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help("Dismiss notification")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(tint.opacity(0.12))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }
}
