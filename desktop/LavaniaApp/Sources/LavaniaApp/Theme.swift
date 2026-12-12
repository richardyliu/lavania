import AppKit
import LavaniaAppCore
import SwiftUI

enum LavaniaStatusLevel: Sendable, Equatable {
    case active
    case warning
    case offline
    case neutral

    var color: Color {
        switch self {
        case .active:
            return .green
        case .warning:
            return .orange
        case .offline:
            return .red
        case .neutral:
            return .secondary
        }
    }

    var badgeBackground: Color {
        color.opacity(0.14)
    }

    var badgeBorder: Color {
        color.opacity(0.32)
    }
}

enum LavaniaTheme {
    static let cardCornerRadius: CGFloat = 12
    static let pillCornerRadius: CGFloat = 8
    static let pagePadding: CGFloat = 24
    static let sectionSpacing: CGFloat = 20
    static let cardPadding: CGFloat = 16

    static var cardBackground: Color {
        Color(nsColor: .controlBackgroundColor)
    }

    static var subtleSurface: Color {
        Color(nsColor: .underPageBackgroundColor)
    }

    static var codeSurface: Color {
        Color(nsColor: .textBackgroundColor)
    }

    static var cardBorder: Color {
        Color(nsColor: .separatorColor).opacity(0.55)
    }

    static func statusLevel(daemonReachable: Bool, overview: DesktopOverview?) -> LavaniaStatusLevel {
        guard daemonReachable, let overview, overview.daemonRunning else {
            return .offline
        }
        if overview.capturePaused || overview.captureState.lowercased() == "paused" {
            return .warning
        }
        if overview.captureState.lowercased() == "stopped" {
            return .warning
        }
        return .active
    }

    static func statusLabel(daemonReachable: Bool, overview: DesktopOverview?) -> String {
        guard daemonReachable, let overview, overview.daemonRunning else {
            return "Offline"
        }
        if overview.capturePaused || overview.captureState.lowercased() == "paused" {
            return "Paused"
        }
        if overview.captureState.lowercased() == "stopped" {
            return "Stopped"
        }
        return "Active"
    }

    static func tierPillText(overview: DesktopOverview?) -> String {
        guard let hardware = overview?.hardware else {
            return "Tier Pending"
        }
        let tier = hardware.tier.isEmpty ? "Unknown" : hardware.tier
        let chip = hardware.chipBrand.trimmingCharacters(in: .whitespacesAndNewlines)
        if chip.isEmpty {
            return "Tier \(tier)"
        }
        return "Tier \(tier) · \(chip)"
    }

    static func formatBytes(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(max(0, bytes)), countStyle: .file)
    }

    static func formatGigabytes(_ gb: Double) -> String {
        String(format: "%.1f GB", gb)
    }

    static func formatMegabytes(_ mb: Double) -> String {
        if mb >= 1024 {
            return String(format: "%.2f GB", mb / 1024.0)
        }
        return String(format: "%.0f MB", mb)
    }

    static func formatLatency(_ ms: Double?) -> String {
        guard let ms else {
            return "—"
        }
        if ms < 1 {
            return "< 1 ms"
        }
        return String(format: "%.0f ms", ms)
    }

    @MainActor
    static func copyToPasteboard(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
    }

    @MainActor
    static func revealInFinder(path: String) {
        let url = URL(fileURLWithPath: path)
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    @MainActor
    static func openFile(path: String) {
        let url = URL(fileURLWithPath: path)
        NSWorkspace.shared.open(url)
    }
}

struct StatusDot: View {
    let level: LavaniaStatusLevel
    var size: CGFloat = 8

    var body: some View {
        Circle()
            .fill(level.color)
            .frame(width: size, height: size)
            .overlay(
                Circle()
                    .strokeBorder(level.color.opacity(0.4), lineWidth: 1)
            )
    }
}

struct StatusBadge: View {
    let text: String
    let level: LavaniaStatusLevel
    var systemImage: String? = nil

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(level.color)
            } else {
                StatusDot(level: level, size: 7)
            }
            Text(text)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(
            RoundedRectangle(cornerRadius: LavaniaTheme.pillCornerRadius, style: .continuous)
                .fill(level.badgeBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: LavaniaTheme.pillCornerRadius, style: .continuous)
                .strokeBorder(level.badgeBorder, lineWidth: 1)
        )
    }
}

struct PillTag: View {
    let text: String
    var systemImage: String? = nil
    var tint: Color = .secondary

    var body: some View {
        HStack(spacing: 5) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(tint)
            }
            Text(text)
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(
            RoundedRectangle(cornerRadius: LavaniaTheme.pillCornerRadius, style: .continuous)
                .fill(tint.opacity(0.10))
        )
        .overlay(
            RoundedRectangle(cornerRadius: LavaniaTheme.pillCornerRadius, style: .continuous)
                .strokeBorder(tint.opacity(0.24), lineWidth: 1)
        )
    }
}

struct SurfaceCard<HeaderTrailing: View, Content: View>: View {
    let title: String?
    let subtitle: String?
    let systemImage: String?
    @ViewBuilder let headerTrailing: HeaderTrailing
    @ViewBuilder let content: Content

    init(
        title: String? = nil,
        subtitle: String? = nil,
        systemImage: String? = nil,
        @ViewBuilder headerTrailing: () -> HeaderTrailing = { EmptyView() },
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.headerTrailing = headerTrailing()
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if title != nil || subtitle != nil {
                HStack(alignment: .top, spacing: 10) {
                    if let systemImage {
                        Image(systemName: systemImage)
                            .font(.title3.weight(.medium))
                            .foregroundStyle(.secondary)
                            .frame(width: 24, height: 24)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        if let title {
                            Text(title)
                                .font(.headline)
                                .foregroundStyle(.primary)
                        }
                        if let subtitle {
                            Text(subtitle)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 8)
                    headerTrailing
                }
            }
            content
        }
        .padding(LavaniaTheme.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                .fill(LavaniaTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }
}

struct SectionHeader<Trailing: View>: View {
    let title: String
    let subtitle: String
    @ViewBuilder let trailing: Trailing

    init(
        title: String,
        subtitle: String,
        @ViewBuilder trailing: () -> Trailing = { EmptyView() }
    ) {
        self.title = title
        self.subtitle = subtitle
        self.trailing = trailing()
    }

    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.largeTitle.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            trailing
        }
    }
}

struct MetricTile: View {
    let title: String
    let value: String
    let detail: String
    let systemImage: String
    var statusLevel: LavaniaStatusLevel = .neutral

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(statusLevel == .neutral ? Color.secondary : statusLevel.color)
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                if statusLevel != .neutral {
                    StatusDot(level: statusLevel, size: 7)
                }
            }

            Text(value)
                .font(.title2.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)

            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                .fill(LavaniaTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: LavaniaTheme.cardCornerRadius, style: .continuous)
                .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
        )
    }
}

struct KeyValueRow: View {
    let label: String
    let value: String
    var monospaced: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value)
                .font(monospaced ? .subheadline.monospaced() : .subheadline.monospacedDigit())
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }
}

struct OfflineDaemonCard: View {
    let title: String
    let message: String
    let isBusy: Bool
    let onStartDaemon: () -> Void
    let onRetry: () -> Void

    var body: some View {
        SurfaceCard {
            VStack(spacing: 16) {
                Image(systemName: "bolt.horizontal.circle")
                    .font(.system(size: 40, weight: .light))
                    .foregroundStyle(.orange)

                VStack(spacing: 6) {
                    Text(title)
                        .font(.title3.weight(.semibold))
                    Text(message)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 480)
                }

                HStack(spacing: 10) {
                    Button {
                        onStartDaemon()
                    } label: {
                        Label("Start Local Daemon", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy)

                    Button {
                        onRetry()
                    } label: {
                        Label("Retry Connection", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
        }
    }
}
