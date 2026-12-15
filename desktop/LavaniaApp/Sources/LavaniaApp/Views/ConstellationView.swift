import AppKit
import LavaniaAppCore
import SwiftUI
import WebKit

struct ConstellationView: View {
    @Bindable var appState: AppState
    @State private var bootstrapURL: URL?
    @State private var reloadNonce = UUID()
    @State private var isBootstrapping = false
    @State private var isWebLoading = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(spacing: 0) {
            toolbarHeader

            Divider()

            ZStack {
                if let url = bootstrapURL, appState.daemonReachable {
                    ConstellationWebView(
                        url: url,
                        reloadNonce: reloadNonce,
                        isLoading: $isWebLoading,
                        navigationError: $errorMessage
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if isBootstrapping {
                    VStack(spacing: 12) {
                        ProgressView()
                            .controlSize(.large)
                        Text("Authenticating loopback 3D Constellation session...")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        OfflineDaemonCard(
                            title: appState.daemonReachable ? "Unable to Load 3D Constellation" : "3D Constellation Unavailable Offline",
                            message: errorMessage ?? "The 3D Constellation Viewer connects exclusively to the local loopback daemon (\(appState.baseURL.absoluteString)/model). Start the daemon and retry.",
                            isBusy: appState.isBusyAction || isBootstrapping,
                            onStartDaemon: {
                                Task {
                                    await appState.startLocalDaemon()
                                    await loadBootstrapURL()
                                }
                            },
                            onRetry: {
                                Task {
                                    await appState.refreshAll()
                                    await loadBootstrapURL()
                                }
                            }
                        )
                        .padding(LavaniaTheme.pagePadding)
                    }
                }
            }
        }
        .background(LavaniaTheme.subtleSurface, ignoresSafeAreaEdges: [])
        .task {
            await loadBootstrapURL()
        }
        .onChange(of: appState.daemonReachable) { _, isReachable in
            if isReachable && bootstrapURL == nil {
                Task { await loadBootstrapURL() }
            }
        }
    }

    private var toolbarHeader: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("3D Constellation")
                    .font(.headline)
                Text("Loopback-isolated interactive personal model viewer")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            PillTag(
                text: appState.baseURL.host ?? "127.0.0.1",
                systemImage: "lock.fill",
                tint: .green
            )

            if isBootstrapping || isWebLoading {
                ProgressView()
                    .controlSize(.small)
            }

            Spacer(minLength: 8)

            Button {
                Task { await reloadConstellation() }
            } label: {
                Label("Reload", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .disabled(isBootstrapping)

            Button {
                Task { await openInDefaultBrowser() }
            } label: {
                Label("Open in Browser", systemImage: "safari")
            }
            .buttonStyle(.bordered)
            .disabled(!appState.daemonReachable || isBootstrapping)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(LavaniaTheme.subtleSurface, ignoresSafeAreaEdges: [])
    }

    private func loadBootstrapURL() async {
        isBootstrapping = true
        errorMessage = nil
        defer { isBootstrapping = false }

        do {
            let url = try await appState.fetchConstellationBootstrapURL()
            guard LavaniaAPIClient.isLoopbackURL(url) else {
                bootstrapURL = nil
                errorMessage = "Blocked non-loopback Constellation URL for security."
                return
            }
            bootstrapURL = url
            reloadNonce = UUID()
        } catch {
            bootstrapURL = nil
            errorMessage = error.localizedDescription
        }
    }

    private func reloadConstellation() async {
        await loadBootstrapURL()
    }

    private func openInDefaultBrowser() async {
        do {
            let url = try await appState.fetchConstellationBootstrapURL()
            guard LavaniaAPIClient.isLoopbackURL(url) else {
                errorMessage = "Refused to open non-loopback URL."
                return
            }
            NSWorkspace.shared.open(url)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct ConstellationWebView: NSViewRepresentable {
    let url: URL
    let reloadNonce: UUID
    @Binding var isLoading: Bool
    @Binding var navigationError: String?

    func makeCoordinator() -> Coordinator {
        Coordinator(isLoading: $isLoading, navigationError: $navigationError)
    }

    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()

        let preferences = WKWebpagePreferences()
        preferences.allowsContentJavaScript = true
        configuration.defaultWebpagePreferences = preferences

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.appearance = NSAppearance(named: .darkAqua)
        webView.setValue(false, forKey: "drawsBackground")

        context.coordinator.loadIfLoopback(url: url, nonce: reloadNonce, in: webView)
        return webView
    }

    func updateNSView(_ webView: WKWebView, context: Context) {
        context.coordinator.loadIfLoopback(url: url, nonce: reloadNonce, in: webView)
    }

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        @Binding var isLoading: Bool
        @Binding var navigationError: String?
        private var lastLoadedNonce: UUID?

        init(isLoading: Binding<Bool>, navigationError: Binding<String?>) {
            _isLoading = isLoading
            _navigationError = navigationError
        }

        func loadIfLoopback(url: URL, nonce: UUID, in webView: WKWebView) {
            guard lastLoadedNonce != nonce else { return }
            guard Self.isAllowedNavigationURL(url) else {
                navigationError = "Blocked non-loopback URL in embedded viewer."
                return
            }
            lastLoadedNonce = nonce
            navigationError = nil
            isLoading = true
            let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            webView.load(request)
        }

        static func isAllowedNavigationURL(_ url: URL) -> Bool {
            if url.absoluteString.lowercased() == "about:blank" {
                return true
            }
            return LavaniaAPIClient.isLoopbackURL(url)
        }

        static func isExternalWebLink(_ url: URL) -> Bool {
            guard let scheme = url.scheme?.lowercased() else { return false }
            return scheme == "https" || scheme == "http"
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction
        ) async -> WKNavigationActionPolicy {
            guard let targetURL = navigationAction.request.url else {
                return .cancel
            }

            if Self.isAllowedNavigationURL(targetURL) {
                return .allow
            }

            if navigationAction.navigationType == .linkActivated, Self.isExternalWebLink(targetURL) {
                NSWorkspace.shared.open(targetURL)
            }
            return .cancel
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            guard let targetURL = navigationAction.request.url else {
                return nil
            }
            if Self.isAllowedNavigationURL(targetURL) {
                webView.load(navigationAction.request)
            } else if Self.isExternalWebLink(targetURL) {
                NSWorkspace.shared.open(targetURL)
            }
            return nil
        }

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            isLoading = true
            navigationError = nil
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            isLoading = false
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            isLoading = false
            let nsError = error as NSError
            if nsError.code != NSURLErrorCancelled {
                navigationError = error.localizedDescription
            }
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            isLoading = false
            let nsError = error as NSError
            if nsError.code != NSURLErrorCancelled {
                navigationError = error.localizedDescription
            }
        }
    }
}
