import AppKit
import LavaniaAppCore
import SwiftUI

@main
struct LavaniaDesktopApp: App {
    @State private var appState = AppState()
    @State private var isSidebarVisible = true

    var body: some Scene {
        WindowGroup("Lavania", id: "main") {
            MainWindowView(appState: appState, isSidebarVisible: $isSidebarVisible)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .windowStyle(.titleBar)
        .windowToolbarStyle(.unified(showsTitle: true))
        .defaultSize(width: 1180, height: 760)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About Lavania & Licenses") {
                    appState.selectedSection = .licenses
                }
            }

            CommandGroup(replacing: .sidebar) {
                Button(isSidebarVisible ? "Hide Sidebar" : "Show Sidebar") {
                    withAnimation(.easeOut(duration: 0.15)) {
                        isSidebarVisible.toggle()
                    }
                }
                .keyboardShortcut("s", modifiers: [.command, .option])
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

                Button("Quick Setup...") {
                    Task {
                        await appState.presentQuickSetup()
                    }
                }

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
    @Binding var isSidebarVisible: Bool

    var body: some View {
        HStack(spacing: 0) {
            HStack(spacing: 0) {
                SidebarView(appState: appState)
                    .frame(width: 232)
                Divider()
            }
            .frame(width: isSidebarVisible ? 233 : 0, alignment: .trailing)
            .clipped()
            .allowsHitTesting(isSidebarVisible)
            .accessibilityHidden(!isSidebarVisible)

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
                    .transaction { transaction in
                        transaction.animation = nil
                    }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(LavaniaTheme.subtleSurface)
        }
        .clipped()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle(appState.selectedSection.title)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    withAnimation(.easeOut(duration: 0.15)) {
                        isSidebarVisible.toggle()
                    }
                } label: {
                    Label(
                        isSidebarVisible ? "Hide Sidebar" : "Show Sidebar",
                        systemImage: "sidebar.leading"
                    )
                }
                .help(isSidebarVisible ? "Hide sidebar (⌥⌘S)" : "Show sidebar (⌥⌘S)")
            }

            if !appState.pendingKnocks.isEmpty {
                ToolbarItem(placement: .automatic) {
                    Button {
                        appState.selectedSection = .agents
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.shield.fill")
                                .foregroundStyle(.orange)
                            Text(
                                "\(appState.pendingKnocks.count) Pending Knock\(appState.pendingKnocks.count == 1 ? "" : "s")"
                            )
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                        }
                        .padding(.horizontal, 8)
                        .fixedSize()
                    }
                    .help("Review pending visitor agent knock requests")
                }
            }

            ToolbarItem(placement: .automatic) {
                Button {
                    Task {
                        await appState.presentQuickSetup()
                    }
                } label: {
                    Label("Quick Setup", systemImage: "wand.and.stars")
                }
                .help("Open 60-second Quick Setup")
            }

            ToolbarItem(placement: .automatic) {
                ToolbarStatusIndicator(
                    text: LavaniaTheme.statusLabel(
                        daemonReachable: appState.daemonReachable,
                        overview: appState.overview
                    ),
                    level: LavaniaTheme.statusLevel(
                        daemonReachable: appState.daemonReachable,
                        overview: appState.overview
                    )
                )
                .help("Lavania local daemon and capture status")
            }

            ToolbarItemGroup(placement: .primaryAction) {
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
        .task {
            appState.startPolling(intervalSeconds: 3)
            await appState.refreshAll()
        }
        .sheet(isPresented: $appState.isOnboardingPresented) {
            OnboardingSheetView(appState: appState)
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

private struct ToolbarStatusIndicator: View {
    let text: String
    let level: LavaniaStatusLevel

    var body: some View {
        HStack(spacing: 6) {
            StatusDot(level: level, size: 7)
            Text(text)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .fixedSize()
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Capture status: \(text)")
    }
}

private struct BannerStrip: View {
    let errorBanner: String?
    let infoBanner: String?
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 8) {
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
        .padding(.horizontal, LavaniaTheme.pagePadding)
        .padding(.top, 12)
        .padding(.bottom, 4)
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
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(tint.opacity(0.11))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(tint.opacity(0.26), lineWidth: 1)
        )
    }
}
