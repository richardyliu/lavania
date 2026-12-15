import Foundation
import Testing
@testable import LavaniaAppCore

private final class NativeCommandRecorder: @unchecked Sendable {
    struct Call: Sendable, Equatable {
        let executablePath: String
        let arguments: [String]
        let dataDirEnv: String?
    }

    private let lock = NSLock()
    private var storage: [Call] = []

    func record(executable: URL, arguments: [String], environment: [String: String]) {
        lock.lock()
        storage.append(
            Call(
                executablePath: executable.path,
                arguments: arguments,
                dataDirEnv: environment[RuntimeSupervisor.dataDirEnvKey]
            )
        )
        lock.unlock()
    }

    var calls: [Call] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

@Suite("Native Rust Runtime & Wire Compatibility Tests")
struct NativeRustRuntimeTests {
    private func createExecutable(at url: URL) throws {
        try "#!/bin/sh\necho ok\n".write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o755],
            ofItemAtPath: url.path
        )
    }

    // MARK: - RuntimeSupervisor Native Rust Resolution & Invocation

    @Test("Prefers bundled lavania-rs over legacy Lavania Backend and reports Native Rust Runtime")
    func prefersBundledNativeRustRuntimeOverLegacyBackend() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lavania-rust-runtime-test-\(UUID().uuidString)", isDirectory: true)
        let runtimeDir = tempDir.appendingPathComponent("runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let rustURL = runtimeDir.appendingPathComponent("lavania-rs")
        let legacyBackendURL = runtimeDir.appendingPathComponent("Lavania Backend")
        let legacyCliURL = runtimeDir.appendingPathComponent("lavania")

        try createExecutable(at: rustURL)
        try createExecutable(at: legacyBackendURL)
        try createExecutable(at: legacyCliURL)

        let source = RuntimeSupervisor.resolveRuntimeSource(
            bundleResourceURL: tempDir,
            environment: ["PATH": ""]
        )

        #expect(source == .bundled(rustURL))
        #expect(source.isNativeRust)
        #expect(source.description == "Native Rust Runtime (lavania-rs)")

        let supervisor = RuntimeSupervisor(
            bundleResourceURL: tempDir,
            environment: ["PATH": ""]
        )
        #expect(supervisor.source == .bundled(rustURL))
        #expect(supervisor.sourceDescription == "Native Rust Runtime (lavania-rs)")
    }

    @Test("Falls back to legacy bundled binaries when lavania-rs is absent or non-executable")
    func fallsBackToLegacyBundledBinariesInPriorityOrder() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lavania-fallback-test-\(UUID().uuidString)", isDirectory: true)
        let runtimeDir = tempDir.appendingPathComponent("runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Place a non-executable lavania-rs stub alongside executable Lavania Backend.
        let nonExecRustURL = runtimeDir.appendingPathComponent("lavania-rs")
        try "placeholder".write(to: nonExecRustURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o644],
            ofItemAtPath: nonExecRustURL.path
        )

        let legacyBackendURL = runtimeDir.appendingPathComponent("Lavania Backend")
        let legacyCliURL = runtimeDir.appendingPathComponent("lavania")
        try createExecutable(at: legacyBackendURL)
        try createExecutable(at: legacyCliURL)

        let backendSource = RuntimeSupervisor.resolveRuntimeSource(
            bundleResourceURL: tempDir,
            environment: ["PATH": ""]
        )
        #expect(backendSource == .bundled(legacyBackendURL))
        #expect(!backendSource.isNativeRust)
        #expect(backendSource.description == "Bundled Runtime (Lavania Backend)")

        try FileManager.default.removeItem(at: legacyBackendURL)
        let cliSource = RuntimeSupervisor.resolveRuntimeSource(
            bundleResourceURL: tempDir,
            environment: ["PATH": ""]
        )
        #expect(cliSource == .bundled(legacyCliURL))
        #expect(!cliSource.isNativeRust)
        #expect(cliSource.description == "Bundled Runtime (lavania)")
    }

    @Test("Prefers lavania-rs on PATH when bundled runtime is absent")
    func prefersNativeRustOnPathOverLegacyCli() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lavania-path-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let rustOnPath = tempDir.appendingPathComponent("lavania-rs")
        let legacyOnPath = tempDir.appendingPathComponent("lavania")
        try createExecutable(at: rustOnPath)
        try createExecutable(at: legacyOnPath)

        let source = RuntimeSupervisor.resolveRuntimeSource(
            bundleResourceURL: nil,
            environment: ["PATH": tempDir.path]
        )
        #expect(source == .pathExecutable(rustOnPath))
        #expect(source.isNativeRust)
        #expect(source.description == "Native Rust Runtime (\(rustOnPath.path))")
    }

    @Test("Invokes lavania-rs start/stop and propagates LAVANIA_ROOT into LAVANIA_DATA_DIR")
    func invokesNativeRustStartStopAndPropagatesDataDir() async throws {
        let recorder = NativeCommandRecorder()
        let rustURL = URL(fileURLWithPath: "/Users/tester/Lavania.app/Contents/Resources/runtime/lavania-rs")

        let supervisor = RuntimeSupervisor(
            source: .bundled(rustURL),
            environment: [
                LavaniaAPIClient.rootEnvKey: "/Users/tester/.lavania-custom",
            ],
            commandRunner: { executable, args, _, env in
                recorder.record(executable: executable, arguments: args, environment: env)
                return RuntimeCommandResult(
                    exitCode: 0,
                    stdout: "Started lavania-rs daemon (pid=4242, 127.0.0.1:8742).",
                    stderr: ""
                )
            },
            reachabilityChecker: { _ in true }
        )

        #expect(supervisor.sourceDescription == "Native Rust Runtime (lavania-rs)")
        let startOutput = try await supervisor.startDaemon()
        let stopOutput = try await supervisor.stopDaemon()

        #expect(startOutput.contains("lavania-rs"))
        #expect(stopOutput.contains("lavania-rs"))
        #expect(recorder.calls.count == 2)
        #expect(recorder.calls[0] == NativeCommandRecorder.Call(
            executablePath: rustURL.path,
            arguments: ["start"],
            dataDirEnv: "/Users/tester/.lavania-custom"
        ))
        #expect(recorder.calls[1] == NativeCommandRecorder.Call(
            executablePath: rustURL.path,
            arguments: ["stop"],
            dataDirEnv: "/Users/tester/.lavania-custom"
        ))

        // Explicit LAVANIA_DATA_DIR takes precedence over LAVANIA_ROOT.
        let explicitRecorder = NativeCommandRecorder()
        let explicitSupervisor = RuntimeSupervisor(
            source: .bundled(rustURL),
            environment: [
                LavaniaAPIClient.rootEnvKey: "/Users/tester/.lavania-root",
                RuntimeSupervisor.dataDirEnvKey: "/Users/tester/.lavania-explicit",
            ],
            commandRunner: { executable, args, _, env in
                explicitRecorder.record(executable: executable, arguments: args, environment: env)
                return RuntimeCommandResult(exitCode: 0, stdout: "", stderr: "")
            },
            reachabilityChecker: { _ in true }
        )

        let defaultMsg = try await explicitSupervisor.startDaemon()
        #expect(defaultMsg == "Lavania daemon started.")
        #expect(explicitRecorder.calls.first?.dataDirEnv == "/Users/tester/.lavania-explicit")
    }

    // MARK: - Canonical lavania-rs serve Wire-Compatibility Decoding Tests

    @Test("Decodes canonical lavania-rs serve DesktopOverview response")
    func decodesCanonicalRustDesktopOverview() throws {
        let json = """
        {
          "success": true,
          "data": {
            "daemon_running": true,
            "daemon_pid": 48152,
            "daemon_version": "0.1.0",
            "capture_state": "active",
            "capture_paused": false,
            "hardware": {
              "os_name": "macos",
              "arch": "aarch64",
              "chip_brand": "Apple M3 Pro",
              "total_ram_gb": 36.0,
              "available_ram_gb": 19.8,
              "disk_free_gb": 64.0,
              "has_metal": true,
              "has_cuda": false,
              "has_npu": true,
              "on_ac_power": true,
              "memory_pressure": "nominal",
              "tier": "xl",
              "tier_label": "Tier XL (32+ GB Sovereign)",
              "tier_override": "auto",
              "edge_model": "LFM2.5-24B-A2B-Q4_TILE",
              "edge_fast_pii_model": "LFM2-350M-Q4_TILE",
              "edge_backend": "mlx-lm",
              "embedding_model": "sqlite-fts5-hybrid",
              "tier2_default_mode": "sovereign_local",
              "tier2_local_model": "LFM2.5-24B-A2B-Q4_TILE",
              "ram_resident_budget_mb": 2048,
              "ram_batch_peak_budget_mb": 8192,
              "heavy_job_allowed": true,
              "heavy_job_action": "allow",
              "heavy_job_reason": "Sufficient unified memory for local structural model builds."
            },
            "edge": {
              "enabled": true,
              "running": true,
              "healthy": true,
              "backend": "mlx-lm",
              "model_id": "LFM2.5-24B-A2B-Q4_TILE",
              "loopback_url": "http://127.0.0.1:8743",
              "pid": 48152,
              "rss_mb": 42.0,
              "latency_ms": 12.5,
              "idle_evict_seconds": 300,
              "weights_downloaded": true,
              "catalog": [
                {
                  "model_id": "LFM2-350M-Q4_TILE",
                  "backend": "mlx-lm",
                  "filename": "LFM2-350M-Q4_TILE.gguf",
                  "size_hint_mb": 240.0,
                  "downloaded": true,
                  "local_path": "/Users/tester/.lavania/models/LFM2-350M-Q4_TILE.gguf"
                },
                {
                  "model_id": "LFM2.5-24B-A2B-Q4_TILE",
                  "backend": "mlx-lm",
                  "filename": "LFM2.5-24B-A2B-Q4_TILE.gguf",
                  "size_hint_mb": 14200.0,
                  "downloaded": false,
                  "local_path": null
                }
              ]
            },
            "privacy": {
              "l0_enabled": true,
              "l1_enabled": true,
              "l2_enabled": true,
              "fail_closed": true,
              "rehydrate_high_sensitivity": false,
              "vault_total_entries": 4,
              "counts_by_category": {
                "EMAIL": 2,
                "PERSON": 2
              },
              "counts_by_sensitivity": {
                "medium": 4
              },
              "keychain_backend": "macos_keychain"
            },
            "model_counts": {
              "points": 120,
              "lines": 48,
              "faces": 16,
              "volumes": 1,
              "root": 1,
              "last_build_at": "2026-12-15T06:00:00Z"
            },
            "human_md_path": "/Users/tester/.lavania/HUMAN.md",
            "human_md_exists": true,
            "human_md_bytes": 4096,
            "permissions": {
              "accessibility": true,
              "screen_recording": true,
              "ocr_ready": true,
              "ocr_backend": "apple_vision",
              "ocr_state": "ready",
              "ocr_enabled": true,
              "ocr_runtime_available": true,
              "ocr_models_available": true,
              "ocr_detail": "Local on-device OCR active"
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
        #expect(overview.daemonPid == 48152)
        #expect(overview.daemonVersion == "0.1.0")
        #expect(overview.captureState == "active")
        #expect(!overview.capturePaused)
        #expect(overview.hardware.edgeBackend == "mlx-lm")
        #expect(overview.hardware.tier == "xl")
        #expect(overview.hardware.hasMetal)
        #expect(overview.hardware.hasNpu)
        #expect(overview.edge.catalog.count == 2)
        #expect(overview.edge.catalog[0].downloaded)
        #expect(overview.edge.catalog[1].localPath == nil)
        #expect(overview.privacy.failClosed)
        #expect(overview.privacy.keychainBackend == "macos_keychain")
        #expect(overview.privacy.countsByCategory["EMAIL"] == 2)
        #expect(overview.modelCounts.points == 120)
        #expect(overview.modelCounts.lastBuildAt == "2026-12-15T06:00:00Z")
        #expect(overview.humanMdExists)
        #expect(overview.permissions.ocrBackend == "apple_vision")
    }

    @Test("Decodes canonical lavania-rs serve OnboardingStateDTO and PrivacyGuardStateDTO responses")
    func decodesCanonicalRustOnboardingAndPrivacyGuard() throws {
        let decoder = LavaniaAPIClient.makeDecoder()

        let onboardingJSON = """
        {
          "success": true,
          "data": {
            "completed": true,
            "completed_at": "2026-12-15T05:30:00Z",
            "skipped_cloud_setup": true,
            "first_ask_completed": true,
            "shim_installed": true,
            "hardware_summary": "Apple M3 Pro • 36.0 GB • Tier XL (32+ GB Sovereign)",
            "accessibility_granted": true,
            "edge_ready": true,
            "capture_running": true
          }
        }
        """
        let onboardingEnv = try decoder.decode(
            ApiEnvelope<OnboardingStateDTO>.self,
            from: Data(onboardingJSON.utf8)
        )
        let onboarding = try #require(onboardingEnv.data)
        #expect(onboarding.completed)
        #expect(onboarding.completedAt == "2026-12-15T05:30:00Z")
        #expect(onboarding.skippedCloudSetup)
        #expect(onboarding.firstAskCompleted)
        #expect(onboarding.shimInstalled)
        #expect(onboarding.accessibilityGranted)
        #expect(onboarding.edgeReady)
        #expect(onboarding.captureRunning)

        let privacyGuardJSON = """
        {
          "success": true,
          "data": {
            "exclude_private_browsing": true,
            "exclude_password_managers": true,
            "exclude_banking_finance": true,
            "excluded_apps": ["1Password", "Signal"],
            "excluded_domains": ["bank.example.com", "vault.example.com"],
            "max_storage_gb": 10.0,
            "retention_days": 30,
            "auto_prune_enabled": true,
            "preset_counts": {
              "password_managers": 12,
              "banking_finance": 24,
              "private_browsing_patterns": 8
            },
            "skip_stats": {
              "skipped_private_browsing": 5,
              "skipped_category": 14,
              "skipped_custom": 2,
              "total_skipped": 21
            },
            "storage": {
              "captures_bytes": 1048576,
              "screenshots_bytes": 2097152,
              "audio_bytes": 524288,
              "index_db_bytes": 4194304,
              "memory_bytes": 131072,
              "models_bytes": 251658240,
              "total_managed_bytes": 7995392,
              "quota_bytes": 10737418240,
              "utilization_pct": 0.07
            }
          }
        }
        """
        let guardEnv = try decoder.decode(
            ApiEnvelope<PrivacyGuardStateDTO>.self,
            from: Data(privacyGuardJSON.utf8)
        )
        let guardState = try #require(guardEnv.data)
        #expect(guardState.excludePrivateBrowsing)
        #expect(guardState.excludedApps == ["1Password", "Signal"])
        #expect(guardState.excludedDomains == ["bank.example.com", "vault.example.com"])
        #expect(guardState.retentionDays == 30)
        #expect(guardState.presetCounts.passwordManagers == 12)
        #expect(guardState.skipStats.totalSkipped == 21)
        #expect(guardState.storage.indexDbBytes == 4_194_304)
        #expect(guardState.storage.utilizationPct == 0.07)
    }

    @Test("Decodes canonical lavania-rs serve AgentPoliciesPayload, LocalAudioStatusDTO, and DataSourcesPayload responses")
    func decodesCanonicalRustAccessAudioAndSources() throws {
        let decoder = LavaniaAPIClient.makeDecoder()

        let policiesJSON = """
        {
          "success": true,
          "data": {
            "policies": [
              {
                "agent_id": "claude-code",
                "display_name": "Claude Code",
                "has_token": true,
                "status": "active",
                "allowed_domains": ["work", "projects", "calendar"],
                "allow_receipts": true,
                "allow_writes": false,
                "max_lookback_days": 30,
                "knock_policy": "knock",
                "expires_at": null,
                "last_used_at": "2026-12-15T06:15:00Z",
                "created_at": "2026-12-14T10:00:00Z",
                "updated_at": "2026-12-15T06:15:00Z"
              }
            ]
          }
        }
        """
        let policiesEnv = try decoder.decode(
            ApiEnvelope<AgentPoliciesPayload>.self,
            from: Data(policiesJSON.utf8)
        )
        let policiesPayload = try #require(policiesEnv.data)
        #expect(policiesPayload.policies.count == 1)
        let policy = try #require(policiesPayload.policies.first)
        #expect(policy.agentId == "claude-code")
        #expect(policy.hasToken)
        #expect(policy.allowedDomains == ["work", "projects", "calendar"])
        #expect(policy.maxLookbackDays == 30)
        #expect(policy.knockPolicy == "knock")

        let audioStatusJSON = """
        {
          "success": true,
          "data": {
            "enabled": false,
            "active_engine": "apple_speech",
            "available_engines": ["apple_speech", "whisper_cpp"],
            "recommended_model": "whisper-large-v3-turbo-q4",
            "vad_enabled": true,
            "transcript_count": 3,
            "total_duration_seconds": 184.5
          }
        }
        """
        let audioEnv = try decoder.decode(
            ApiEnvelope<LocalAudioStatusDTO>.self,
            from: Data(audioStatusJSON.utf8)
        )
        let audio = try #require(audioEnv.data)
        #expect(!audio.enabled)
        #expect(audio.activeEngine == "apple_speech")
        #expect(audio.availableEngines == ["apple_speech", "whisper_cpp"])
        #expect(audio.vadEnabled)
        #expect(audio.transcriptCount == 3)
        #expect(audio.totalDurationSeconds == 184.5)

        let sourcesJSON = """
        {
          "success": true,
          "data": {
            "obsidian_vaults": [
              {
                "name": "Engineering Notes",
                "path": "/Users/tester/Documents/EngineeringNotes",
                "markdown_files": 42,
                "imported": true
              }
            ],
            "notion_detected": false,
            "notion_import_count": 0,
            "total_imported_docs": 42,
            "calendar_permission": "authorized",
            "calendar_events_count": 18,
            "calendar_last_synced_at": "2026-12-15T06:10:00Z",
            "health_events_count": 0,
            "ios_companion_connected": false,
            "ios_companion_events_count": 0
          }
        }
        """
        let sourcesEnv = try decoder.decode(
            ApiEnvelope<DataSourcesPayload>.self,
            from: Data(sourcesJSON.utf8)
        )
        let sources = try #require(sourcesEnv.data)
        #expect(sources.obsidianVaults.count == 1)
        #expect(sources.obsidianVaults[0].markdownFiles == 42)
        #expect(sources.totalImportedDocs == 42)
        #expect(sources.calendarPermission == "authorized")
        #expect(sources.calendarEventsCount == 18)
        #expect(sources.calendarLastSyncedAt == "2026-12-15T06:10:00Z")
    }

    @Test("Decodes canonical lavania-rs serve AskResponsePayload, BriefPayload, and PlaybooksListPayload responses")
    func decodesCanonicalRustAskBriefAndPlaybooks() throws {
        let decoder = LavaniaAPIClient.makeDecoder()

        let askJSON = """
        {
          "success": true,
          "data": {
            "answer": "You finalized the native macOS packaging layout and verified Swift tests [1].",
            "citations": [
              {
                "id": "evt:01JH8K2M9X",
                "evidence_id": "evt:01JH8K2M9X",
                "source_type": "ax",
                "app_name": "Xcode",
                "window_title": "RuntimeSupervisor.swift",
                "url_domain": null,
                "speaker": null,
                "timestamp": "2026-12-15T06:20:00Z",
                "title": "RuntimeSupervisor native Rust lookup",
                "quote": "Prefer lavania-rs over legacy Lavania Backend",
                "excerpt": "Updated Contents/Resources/runtime resolution order.",
                "is_direct_evidence": true
              }
            ],
            "cross_domain_links": [
              {
                "kind": "work_calendar",
                "summary": "Release packaging milestone aligned with morning design review",
                "sources": ["work", "calendar"]
              }
            ],
            "mode": "local_hybrid",
            "latency_ms": 8.4
          }
        }
        """
        let askEnv = try decoder.decode(
            ApiEnvelope<AskResponsePayload>.self,
            from: Data(askJSON.utf8)
        )
        let ask = try #require(askEnv.data)
        #expect(ask.mode == "local_hybrid")
        #expect(ask.latencyMs == 8.4)
        #expect(ask.citations.count == 1)
        #expect(ask.citations[0].resolvedEvidenceId == "evt:01JH8K2M9X")
        #expect(ask.citations[0].windowTitle == "RuntimeSupervisor.swift")
        #expect(ask.citations[0].resolvedExcerpt == "Updated Contents/Resources/runtime resolution order.")
        #expect(ask.crossDomainLinks.first?.sources == ["work", "calendar"])

        let briefJSON = """
        {
          "success": true,
          "data": {
            "id": "brief-daily-2026-12-15",
            "period_kind": "daily",
            "period_key": "2026-12-15",
            "summary": "Completed native Rust runtime packaging and verified SwiftUI wire compatibility.",
            "accomplishments": [
              "Switched build_app.sh default mode to native Rust runtime",
              "Verified 3-layer privacy firewall and local SQLite FTS5 hybrid index"
            ],
            "decisions": [
              "Keep legacy PyInstaller behind --python-bundle flag"
            ],
            "blockers": [],
            "time_breakdown": [
              {
                "app_name": "Cursor",
                "minutes": 145.0,
                "share_pct": 58.0
              },
              {
                "app_name": "Terminal",
                "minutes": 105.0,
                "share_pct": 42.0
              }
            ],
            "citations": [
              {
                "id": "evt:01JH8K2M9X",
                "evidence_id": "evt:01JH8K2M9X",
                "source_type": "memory",
                "app_name": "Cursor",
                "window_title": "build_app.sh",
                "url_domain": null,
                "speaker": null,
                "timestamp": "2026-12-15T06:25:00Z",
                "title": "Native packaging cutover",
                "quote": "Default runtime mode switched to lavania-rs",
                "excerpt": "Default runtime mode switched to lavania-rs",
                "is_direct_evidence": true
              }
            ],
            "generated_at": "2026-12-15T06:30:00Z",
            "markdown": "# Daily Brief (2026-12-15)\\n\\nCompleted native Rust runtime packaging."
          }
        }
        """
        let briefEnv = try decoder.decode(
            ApiEnvelope<BriefPayload>.self,
            from: Data(briefJSON.utf8)
        )
        let brief = try #require(briefEnv.data)
        #expect(brief.id == "brief-daily-2026-12-15")
        #expect(brief.periodKind == "daily")
        #expect(brief.accomplishments.count == 2)
        #expect(brief.timeBreakdown.count == 2)
        #expect(brief.timeBreakdown[0].appName == "Cursor")
        #expect(brief.citations.first?.evidenceId == "evt:01JH8K2M9X")

        let playbooksJSON = """
        {
          "success": true,
          "data": {
            "playbooks": [
              {
                "id": "pb-native-release",
                "title": "Native macOS Release Verification",
                "description": "Build and verify Lavania.app with embedded lavania-rs.",
                "source_kind": "mined",
                "enabled": true,
                "triggers": ["release", "build_app.sh"],
                "tools": ["cargo", "swift", "codesign"],
                "steps": [
                  "Compile lavania-rs in release mode",
                  "Compile 5 Swift helpers",
                  "Sign bundle inside-out and verify signature"
                ],
                "expected_output": "Verified dist/Lavania.app and dist/Lavania-0.3.2-arm64.dmg",
                "troubleshooting": ["Run bash -n on packaging scripts first"],
                "evidence_count": 7,
                "updated_at": "2026-12-15T06:32:00Z"
              }
            ],
            "total": 1
          }
        }
        """
        let playbooksEnv = try decoder.decode(
            ApiEnvelope<PlaybooksListPayload>.self,
            from: Data(playbooksJSON.utf8)
        )
        let playbooks = try #require(playbooksEnv.data)
        #expect(playbooks.total == 1)
        #expect(playbooks.playbooks.count == 1)
        let pb = try #require(playbooks.playbooks.first)
        #expect(pb.id == "pb-native-release")
        #expect(pb.sourceKind == "mined")
        #expect(pb.enabled)
        #expect(pb.tools == ["cargo", "swift", "codesign"])
        #expect(pb.evidenceCount == 7)
    }
}
