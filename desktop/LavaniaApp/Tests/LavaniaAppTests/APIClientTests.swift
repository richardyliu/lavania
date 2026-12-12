import Foundation
import Testing
@testable import LavaniaAppCore

// MARK: - Mock URLProtocol

private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static nonisolated(unsafe) var handlers: [String: Handler] = [:]

    static func register(id: String, handler: @escaping Handler) {
        lock.lock()
        handlers[id] = handler
        lock.unlock()
    }

    static func unregister(id: String) {
        lock.lock()
        handlers.removeValue(forKey: id)
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let handlerID = request.value(forHTTPHeaderField: "X-Test-Handler-ID") ?? "default"
        MockURLProtocol.lock.lock()
        let handler = MockURLProtocol.handlers[handlerID] ?? MockURLProtocol.handlers["default"]
        MockURLProtocol.lock.unlock()

        guard let handler else {
            client?.urlProtocol(
                self,
                didFailWithError: URLError(.badServerResponse)
            )
            return
        }

        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private func requestBodyData(from request: URLRequest) -> Data? {
    if let body = request.httpBody {
        return body
    }
    guard let stream = request.httpBodyStream else {
        return nil
    }
    stream.open()
    defer { stream.close() }
    var collected = Data()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while stream.hasBytesAvailable {
        let count = stream.read(&buffer, maxLength: buffer.count)
        if count > 0 {
            collected.append(buffer, count: count)
        } else {
            break
        }
    }
    return collected
}

private final class CommandRecorder: @unchecked Sendable {
    struct Call: Sendable {
        let executable: URL
        let arguments: [String]
    }

    private let lock = NSLock()
    private var stored: [Call] = []

    var calls: [Call] {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }

    func record(executable: URL, arguments: [String]) {
        lock.lock()
        stored.append(Call(executable: executable, arguments: arguments))
        lock.unlock()
    }
}

// MARK: - API Client & Runtime Supervisor Tests

@Suite("Lavania API Client and Runtime Supervisor")
struct APIClientTests {
    private let testToken = "lavania-unit-test-bearer-token-0001"

    private func makeMockSession(
        handlerID: String,
        handler: @escaping MockURLProtocol.Handler
    ) -> URLSession {
        MockURLProtocol.register(id: handlerID, handler: handler)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        config.httpAdditionalHeaders = ["X-Test-Handler-ID": handlerID]
        return URLSession(configuration: config)
    }

    // MARK: - Loopback Guard Tests

    @Test("Allows strictly loopback hosts only")
    func loopbackURLAllowsOnlyStrictLoopbackHosts() {
        #expect(LavaniaAPIClient.isLoopbackURL(URL(string: "http://127.0.0.1:8742")!))
        #expect(LavaniaAPIClient.isLoopbackURL(URL(string: "https://127.0.0.1:8742/desktop/overview")!))
        #expect(LavaniaAPIClient.isLoopbackURL(URL(string: "http://localhost:8742/model")!))
        #expect(LavaniaAPIClient.isLoopbackURL(URL(string: "http://LOCALHOST:8742")!))
        #expect(LavaniaAPIClient.isLoopbackURL(URL(string: "http://[::1]:8742/health")!))

        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "https://example.com")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "http://0.0.0.0:8742")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "http://127.0.0.2:8742")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "http://192.168.1.50:8742")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "file:///Users/tester/.lavania/env")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "ftp://127.0.0.1:21")!))
        #expect(!LavaniaAPIClient.isLoopbackURL(URL(string: "http://user:pass@127.0.0.1:8742")!))
    }

    @Test("Rejects non-loopback base URL before issuing network traffic")
    func nonLoopbackBaseURLIsRejectedBeforeNetworkCall() async {
        let handlerID = UUID().uuidString
        defer { MockURLProtocol.unregister(id: handlerID) }

        let session = makeMockSession(handlerID: handlerID) { _ in
            Issue.record("Network request must never be sent to a non-loopback host")
            throw URLError(.cancelled)
        }
        let client = LavaniaAPIClient(
            baseURL: URL(string: "https://remote.example.com:8742")!,
            token: testToken,
            session: session
        )

        do {
            _ = try await client.fetchOverview()
            Issue.record("Expected nonLoopbackHostRejected error")
        } catch let error as LavaniaAPIError {
            #expect(error == .nonLoopbackHostRejected("remote.example.com"))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    // MARK: - Env Token Parsing Tests

    @Test("Parses env token ignoring comments, quotes, export prefix, and preferring latest value")
    func parseEnvTokenHandlesCommentsQuotesExportAndLastWin() {
        let contents = """
        # Owner runtime environment
        OTHER_KEY=unrelated-value
        # LAVANIA_LOCAL_API_TOKEN=commented-out-token
        LAVANIA_LOCAL_API_TOKEN='first-token-value'
        export LAVANIA_LOCAL_API_TOKEN = "final-bearer-token-999"
        """
        #expect(LavaniaAPIClient.parseEnvToken(contents: contents) == "final-bearer-token-999")
    }

    @Test("Parses unquoted env token with trailing inline comment")
    func parseEnvTokenHandlesUnquotedValueWithInlineComment() {
        let contents = "LAVANIA_LOCAL_API_TOKEN=plain-token-abc123  # generated by daemon\n"
        #expect(LavaniaAPIClient.parseEnvToken(contents: contents) == "plain-token-abc123")
    }

    @Test("Returns nil when env token is missing or empty")
    func parseEnvTokenReturnsNilWhenAbsentOrBlank() {
        #expect(LavaniaAPIClient.parseEnvToken(contents: "# empty file\nOTHER=1\n") == nil)
        #expect(LavaniaAPIClient.parseEnvToken(contents: "LAVANIA_LOCAL_API_TOKEN=\"\"\n") == nil)
    }

    @Test("Default env file path honors LAVANIA_ROOT override")
    func defaultEnvFileURLRespectsLavaniaRootOverride() {
        let url = LavaniaAPIClient.defaultEnvFileURL(
            environment: ["LAVANIA_ROOT": "/Users/tester/custom-lavania"]
        )
        #expect(url.path == "/Users/tester/custom-lavania/env")
    }

    @Test("Loads env token from disk file")
    func loadEnvTokenReadsTemporaryFile() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lavania-env-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let envFile = tempDir.appendingPathComponent("env")
        try "LAVANIA_LOCAL_API_TOKEN=\"file-loaded-token-777\"\n".write(
            to: envFile,
            atomically: true,
            encoding: .utf8
        )

        #expect(LavaniaAPIClient.loadEnvToken(envFileURL: envFile) == "file-loaded-token-777")
    }

    @Test("Reports missing bearer token error when env file does not exist")
    func missingBearerTokenThrowsActionableError() async {
        let missingFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("nonexistent-\(UUID().uuidString)")
        let client = LavaniaAPIClient(
            baseURL: LavaniaAPIClient.defaultBaseURL,
            envFileURL: missingFile
        )

        do {
            _ = try await client.fetchOverview()
            Issue.record("Expected missingBearerToken error")
        } catch let error as LavaniaAPIError {
            #expect(error == .missingBearerToken(missingFile.path))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    // MARK: - DTO Decoding Tests

    @Test("Decodes full DesktopOverview snake_case envelope")
    func decodesDesktopOverviewSnakeCaseEnvelope() throws {
        let json = """
        {
          "success": true,
          "data": {
            "daemon_running": true,
            "daemon_pid": 4321,
            "daemon_version": "0.2.0",
            "capture_state": "active",
            "capture_paused": false,
            "hardware": {
              "os_name": "macOS",
              "arch": "arm64",
              "chip_brand": "Apple M4 Max",
              "total_ram_gb": 64.0,
              "available_ram_gb": 42.5,
              "disk_free_gb": 512.0,
              "has_metal": true,
              "has_cuda": false,
              "has_npu": true,
              "on_ac_power": true,
              "memory_pressure": "normal",
              "tier": "XL",
              "tier_label": "Tier XL",
              "tier_override": "auto",
              "edge_model": "LiquidAI/LFM2.5-1.2B-Instruct",
              "edge_fast_pii_model": "LiquidAI/LFM2-350M-PII-Extract-JP",
              "edge_backend": "mlx",
              "embedding_model": "LiquidAI/LFM2-ColBERT-350M",
              "tier2_default_mode": "hybrid",
              "tier2_local_model": "LiquidAI/LFM2-8B-A1B",
              "ram_resident_budget_mb": 4096,
              "ram_batch_peak_budget_mb": 12288,
              "heavy_job_allowed": true,
              "heavy_job_action": "allow",
              "heavy_job_reason": "AC power and healthy memory headroom"
            },
            "edge": {
              "enabled": true,
              "running": true,
              "healthy": true,
              "backend": "mlx",
              "model_id": "LiquidAI/LFM2.5-1.2B-Instruct",
              "loopback_url": "http://127.0.0.1:8743",
              "pid": 4500,
              "rss_mb": 980.5,
              "latency_ms": 14.2,
              "idle_evict_seconds": 300,
              "weights_downloaded": true,
              "catalog": [
                {
                  "model_id": "LiquidAI/LFM2.5-1.2B-Instruct",
                  "backend": "mlx",
                  "filename": "model.safetensors",
                  "size_hint_mb": 720.0,
                  "downloaded": true,
                  "local_path": "/Users/tester/.lavania/models/model.safetensors"
                }
              ]
            },
            "privacy": {
              "l0_enabled": true,
              "l1_enabled": true,
              "l2_enabled": true,
              "fail_closed": true,
              "rehydrate_high_sensitivity": false,
              "vault_total_entries": 14,
              "counts_by_category": {"email": 5, "person": 9},
              "counts_by_sensitivity": {"high": 4, "medium": 10},
              "keychain_backend": "macos-keychain"
            },
            "model_counts": {
              "points": 120,
              "lines": 45,
              "faces": 12,
              "volumes": 4,
              "root": 1,
              "last_build_at": "2026-12-12T10:00:00Z"
            },
            "human_md_path": "/Users/tester/.lavania/HUMAN.md",
            "human_md_exists": true,
            "human_md_bytes": 4096,
            "permissions": {
              "accessibility": true,
              "screen_recording": true,
              "ocr_ready": true,
              "ocr_backend": "apple-vision"
            }
          }
        }
        """
        let envelope = try LavaniaAPIClient.makeDecoder().decode(
            ApiEnvelope<DesktopOverview>.self,
            from: Data(json.utf8)
        )
        #expect(envelope.success)
        let overview = try #require(envelope.data)
        #expect(overview.daemonRunning)
        #expect(overview.daemonPid == 4321)
        #expect(overview.hardware.chipBrand == "Apple M4 Max")
        #expect(overview.hardware.tier == "XL")
        #expect(overview.edge.catalog.first?.id == "mlx:LiquidAI/LFM2.5-1.2B-Instruct:model.safetensors")
        #expect(overview.privacy.vaultTotalEntries == 14)
        #expect(overview.modelCounts.points == 120)
        #expect(overview.permissions.ocrBackend == "apple-vision")
    }

    @Test("Decodes PrivacyTestPayload and MCPClientsPayload")
    func decodesPrivacyTestAndMCPPayloads() throws {
        let privacyJson = """
        {
          "success": true,
          "data": {
            "l0_masked_text": "Contact alex@example.com with [SECRET_REDACTED]",
            "l0_redaction_count": 1,
            "l0_categories": ["api_key"],
            "l1_spans": [
              {
                "text_preview": "alex@example.com",
                "category": "email",
                "sensitivity": "medium",
                "start": 8,
                "end": 24
              }
            ],
            "l2_pseudonymized_text": "Contact [EMAIL_1] with [SECRET_REDACTED]",
            "l2_tokens_assigned": ["[EMAIL_1]"],
            "ephemeral_vault_only": true
          }
        }
        """
        let privacyEnvelope = try LavaniaAPIClient.makeDecoder().decode(
            ApiEnvelope<PrivacyTestPayload>.self,
            from: Data(privacyJson.utf8)
        )
        let privacy = try #require(privacyEnvelope.data)
        #expect(privacy.l0RedactionCount == 1)
        #expect(privacy.l1Spans.first?.id == "8-24-email")
        #expect(privacy.ephemeralVaultOnly)

        let mcpJson = """
        {
          "success": true,
          "data": {
            "clients": [
              {
                "id": "claude-code",
                "name": "Claude Code",
                "detected": true,
                "installed": false,
                "config_path": "/Users/tester/.claude.json",
                "status_detail": "Detected, not connected"
              }
            ],
            "generic_config_json": "{\\"mcpServers\\": {}}"
          }
        }
        """
        let mcpEnvelope = try LavaniaAPIClient.makeDecoder().decode(
            ApiEnvelope<MCPClientsPayload>.self,
            from: Data(mcpJson.utf8)
        )
        let mcp = try #require(mcpEnvelope.data)
        #expect(mcp.clients.count == 1)
        #expect(mcp.clients.first?.id == "claude-code")
    }

    // MARK: - HTTP Request & Response Tests

    @Test("Sends Bearer auth, snake_case bodies, and resolves constellation bootstrap URL")
    func authenticatedRequestsAndBootstrapResolution() async throws {
        let handlerID = UUID().uuidString
        defer { MockURLProtocol.unregister(id: handlerID) }

        let expectedToken = testToken
        let session = makeMockSession(handlerID: handlerID) { request in
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer \(expectedToken)")
            let url = try #require(request.url)

            let payload: String
            switch (request.httpMethod, url.path) {
            case ("POST", "/auth/browser-bootstrap"):
                #expect(url.query == "view=model")
                payload = #"{"success":true,"data":{"bootstrap_url":"/auth/browser-bootstrap?nonce=testnonce1234567890abcdef12345678","expires_in_seconds":60}}"#
            case ("POST", "/edge/pull"):
                let body = try #require(requestBodyData(from: request))
                let decoded = try JSONSerialization.jsonObject(with: body) as? [String: Any]
                #expect(decoded?["dry_run"] as? Bool == true)
                #expect(decoded?["tier"] as? String == "XL")
                payload = #"{"success":true,"data":{"dry_run":true,"tier":"XL","planned_files":["lfm2.gguf"],"downloaded_files":[],"verified":true,"message":"Planned 1 file."}}"#
            case ("POST", "/privacy/purge-vault"):
                let body = try #require(requestBodyData(from: request))
                let decoded = try JSONSerialization.jsonObject(with: body) as? [String: Any]
                #expect(decoded?["confirm"] as? Bool == true)
                payload = #"{"success":true,"data":{"purged_entries":3,"keys_rotated":true,"message":"Vault purged and keys rotated."}}"#
            case ("POST", "/desktop/model/build"):
                payload = #"{"success":true,"data":{"started":true,"message":"Model build queued."}}"#
            case ("POST", "/mcp/clients/claude-code/install"):
                payload = #"{"success":true,"data":{"client_id":"claude-code","installed":true,"verified":true,"message":"Connected Claude Code.","config_path":"/Users/tester/.claude.json"}}"#
            default:
                Issue.record("Unexpected request: \(request.httpMethod ?? "?") \(url.absoluteString)")
                payload = #"{"success":false,"data":null}"#
            }

            let response = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            return (response, Data(payload.utf8))
        }

        let client = LavaniaAPIClient(
            baseURL: URL(string: "http://127.0.0.1:8742")!,
            token: testToken,
            session: session
        )

        let bootstrapURL = try await client.createConstellationBootstrapURL()
        #expect(
            bootstrapURL.absoluteString
                == "http://127.0.0.1:8742/auth/browser-bootstrap?nonce=testnonce1234567890abcdef12345678"
        )

        let pull = try await client.pullEdge(dryRun: true, tier: "XL", modelId: nil)
        #expect(pull.dryRun)
        #expect(pull.plannedFiles == ["lfm2.gguf"])

        let purge = try await client.purgeVault(confirm: true)
        #expect(purge.purgedEntries == 3)
        #expect(purge.keysRotated)

        let build = try await client.triggerModelBuild()
        #expect(build.started)

        let install = try await client.installMCPClient("claude-code")
        #expect(install.installed)
        #expect(install.verified)
    }

    @Test("Rejects non-loopback bootstrap URL returned by server")
    func bootstrapRejectsNonLoopbackRedirectFromServer() async {
        let handlerID = UUID().uuidString
        defer { MockURLProtocol.unregister(id: handlerID) }

        let session = makeMockSession(handlerID: handlerID) { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            let payload = #"{"success":true,"data":{"bootstrap_url":"https://evil.example.com/steal"}}"#
            return (response, Data(payload.utf8))
        }

        let client = LavaniaAPIClient(
            baseURL: URL(string: "http://127.0.0.1:8742")!,
            token: testToken,
            session: session
        )

        do {
            _ = try await client.createConstellationBootstrapURL()
            Issue.record("Expected nonLoopbackHostRejected error")
        } catch let error as LavaniaAPIError {
            #expect(error == .nonLoopbackHostRejected("evil.example.com"))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("Extracts FastAPI error detail on non-2xx HTTP status")
    func httpErrorExtractsFastAPIDetail() async {
        let handlerID = UUID().uuidString
        defer { MockURLProtocol.unregister(id: handlerID) }

        let session = makeMockSession(handlerID: handlerID) { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 400,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            let payload = #"{"detail":"confirm must be true to purge vault"}"#
            return (response, Data(payload.utf8))
        }

        let client = LavaniaAPIClient(
            baseURL: URL(string: "http://127.0.0.1:8742")!,
            token: testToken,
            session: session
        )

        do {
            _ = try await client.purgeVault(confirm: false)
            Issue.record("Expected httpError")
        } catch let error as LavaniaAPIError {
            #expect(
                error == .httpError(statusCode: 400, detail: "confirm must be true to purge vault")
            )
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("Rejects path traversal in MCP client identifier")
    func installMCPClientRejectsPathTraversalIdentifier() async {
        let client = LavaniaAPIClient(
            baseURL: URL(string: "http://127.0.0.1:8742")!,
            token: testToken
        )

        do {
            _ = try await client.installMCPClient("../etc/passwd")
            Issue.record("Expected invalidURL error")
        } catch let error as LavaniaAPIError {
            if case .invalidURL = error {
                // Expected
            } else {
                Issue.record("Unexpected LavaniaAPIError: \(error)")
            }
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    // MARK: - Runtime Supervisor Tests

    @Test("Prefers bundled Lavania Backend binary over PATH and uv")
    func runtimeSupervisorPrefersBundledRuntimeBinary() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lavania-bundle-test-\(UUID().uuidString)", isDirectory: true)
        let runtimeDir = tempDir.appendingPathComponent("runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let binaryURL = runtimeDir.appendingPathComponent("Lavania Backend")
        try "#!/bin/sh\necho ok\n".write(to: binaryURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o755],
            ofItemAtPath: binaryURL.path
        )

        let source = RuntimeSupervisor.resolveRuntimeSource(
            bundleResourceURL: tempDir,
            environment: ["PATH": ""]
        )
        #expect(source == .bundled(binaryURL))
    }

    @Test("Invokes start and stop subcommands and enforces loopback reachability check")
    func runtimeSupervisorStartAndStopInvokeExpectedSubcommands() async throws {
        let recorder = CommandRecorder()
        let binaryURL = URL(fileURLWithPath: "/Users/tester/bin/lavania")
        let supervisor = RuntimeSupervisor(
            source: .bundled(binaryURL),
            commandRunner: { executable, args, _, _ in
                recorder.record(executable: executable, arguments: args)
                return RuntimeCommandResult(exitCode: 0, stdout: "ok \(args.joined(separator: " "))", stderr: "")
            },
            reachabilityChecker: { _ in true }
        )

        let startMsg = try await supervisor.startDaemon()
        let stopMsg = try await supervisor.stopDaemon()
        let reachable = await supervisor.checkReachability(baseURL: LavaniaAPIClient.defaultBaseURL)
        let nonLoopbackReachable = await supervisor.checkReachability(
            baseURL: URL(string: "https://example.com")!
        )

        #expect(startMsg == "ok start")
        #expect(stopMsg == "ok stop")
        #expect(reachable)
        #expect(!nonLoopbackReachable)
        #expect(recorder.calls.map(\.arguments) == [["start"], ["stop"]])
    }
}
