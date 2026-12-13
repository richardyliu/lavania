import AppKit
import LavaniaAppCore
import SwiftUI

struct PermissionsView: View {
    @Bindable var appState: AppState

    private static let accessibilitySettingsURL = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    )!

    private static let screenCaptureSettingsURL = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
    )!

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Permissions",
                    subtitle: "macOS Privacy Grants & Local On-Device OCR Verification"
                ) {
                    Button {
                        Task { await appState.refreshAll() }
                    } label: {
                        Label("Re-check Permissions", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(appState.isLoading)
                }

                if let permissions = appState.overview?.permissions, appState.daemonReachable {
                    permissionCards(permissions: permissions)
                    guidanceCard
                } else {
                    OfflineDaemonCard(
                        title: "Permission Status Unavailable Offline",
                        message: "Start the local Lavania daemon to verify live Accessibility, Screen Recording, and On-Device OCR status. You can still open macOS System Settings below.",
                        isBusy: appState.isBusyAction,
                        onStartDaemon: {
                            Task { await appState.startLocalDaemon() }
                        },
                        onRetry: {
                            Task { await appState.refreshAll() }
                        }
                    )

                    quickSettingsShortcutsCard
                }
            }
            .padding(LavaniaTheme.pagePadding)
        }
    }

    private func permissionCards(permissions: PermissionsPayload) -> some View {
        VStack(spacing: 14) {
            SurfaceCard(
                title: "Accessibility",
                subtitle: "Reads structured foreground window titles and Accessibility tree text locally",
                systemImage: "accessibility"
            ) {
                StatusBadge(
                    text: permissions.accessibility ? "Granted" : "Action Required",
                    level: permissions.accessibility ? .active : .warning
                )
            } content: {
                HStack(alignment: .center, spacing: 12) {
                    Text(
                        permissions.accessibility
                            ? "Lavania can capture structured macOS Accessibility context locally without taking unnecessary screenshots."
                            : "Enable Lavania in Privacy & Security > Accessibility so structured window text can be indexed locally."
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                    Spacer(minLength: 12)

                    Button {
                        NSWorkspace.shared.open(Self.accessibilitySettingsURL)
                    } label: {
                        Label("Open System Settings", systemImage: "gearshape")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            SurfaceCard(
                title: "Screen Recording",
                subtitle: "Enables local on-device OCR fallback when apps omit Accessibility text",
                systemImage: "rectangle.dashed.badge.record"
            ) {
                StatusBadge(
                    text: permissions.screenRecording ? "Granted" : "Action Required",
                    level: permissions.screenRecording ? .active : .warning
                )
            } content: {
                HStack(alignment: .center, spacing: 12) {
                    Text(
                        permissions.screenRecording
                            ? "Lavania can capture local frames for on-device OCR when needed. Raw pixels never leave your Mac."
                            : "Enable Lavania in Privacy & Security > Screen & System Audio Recording for local OCR fallback."
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                    Spacer(minLength: 12)

                    Button {
                        NSWorkspace.shared.open(Self.screenCaptureSettingsURL)
                    } label: {
                        Label("Open System Settings", systemImage: "gearshape")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            SurfaceCard(
                title: "Local On-Device OCR",
                subtitle: "Multilingual optical character recognition executed strictly on Apple Silicon",
                systemImage: "text.viewfinder"
            ) {
                StatusBadge(
                    text: ocrBadgeText(permissions),
                    level: ocrBadgeLevel(permissions)
                )
            } content: {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(spacing: 8) {
                        KeyValueRow(label: "Active OCR Backend", value: permissions.ocrBackend, monospaced: true)
                        KeyValueRow(label: "OCR State", value: permissions.ocrState, monospaced: true)
                        KeyValueRow(label: "Processing Boundary", value: "100% On-Device (Zero Cloud Upload)")
                    }

                    if !permissions.ocrDetail.isEmpty {
                        Text(permissions.ocrDetail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    HStack(spacing: 10) {
                        if permissions.ocrEnabled {
                            Button {
                                Task { await appState.setLocalOCREnabled(false) }
                            } label: {
                                Label("Disable On-Device OCR", systemImage: "eye.slash")
                            }
                            .buttonStyle(.bordered)
                            .disabled(appState.isBusyAction)
                        } else {
                            Button {
                                Task { await appState.setLocalOCREnabled(true) }
                            } label: {
                                Label("Enable On-Device OCR", systemImage: "text.viewfinder")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(
                                appState.isBusyAction
                                    || !permissions.ocrRuntimeAvailable
                                    || !permissions.ocrModelsAvailable
                            )
                        }

                        Spacer()
                    }
                }
            }
        }
    }

    private func ocrBadgeText(_ permissions: PermissionsPayload) -> String {
        if permissions.ocrReady {
            return "Ready"
        }
        switch permissions.ocrState.lowercased() {
        case "disabled", "disabled_by_environment":
            return "Disabled"
        case "permission_required":
            return "Screen Recording Needed"
        case "models_missing":
            return "Models Missing"
        default:
            return "Unavailable"
        }
    }

    private func ocrBadgeLevel(_ permissions: PermissionsPayload) -> LavaniaStatusLevel {
        if permissions.ocrReady {
            return .active
        }
        switch permissions.ocrState.lowercased() {
        case "disabled", "disabled_by_environment":
            return .neutral
        case "permission_required":
            return .warning
        default:
            return .offline
        }
    }

    private var guidanceCard: some View {
        SurfaceCard(
            title: "macOS Privacy Notes",
            subtitle: "Applying permission changes cleanly",
            systemImage: "info.circle"
        ) {
            VStack(alignment: .leading, spacing: 8) {
                Text("1. After enabling Accessibility or Screen Recording in System Settings, macOS may ask to restart Lavania or toggle the switch off and on again.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Text("2. Captured Accessibility and OCR text stays inside your local ~/.lavania database with 0600 permissions and never leaves loopback without passing the 3-layer Privacy Firewall.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var quickSettingsShortcutsCard: some View {
        SurfaceCard(
            title: "Direct System Settings Links",
            subtitle: "Open macOS Privacy & Security panes directly",
            systemImage: "gearshape.2"
        ) {
            HStack(spacing: 10) {
                Button {
                    NSWorkspace.shared.open(Self.accessibilitySettingsURL)
                } label: {
                    Label("Open Accessibility Settings", systemImage: "accessibility")
                }
                .buttonStyle(.bordered)

                Button {
                    NSWorkspace.shared.open(Self.screenCaptureSettingsURL)
                } label: {
                    Label("Open Screen Recording Settings", systemImage: "rectangle.dashed.badge.record")
                }
                .buttonStyle(.bordered)
            }
        }
    }
}
