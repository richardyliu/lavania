import Foundation

// MARK: - API Response Envelope

public struct ApiEnvelope<T: Codable & Sendable>: Codable, Sendable {
    public let success: Bool
    public let data: T?

    public init(success: Bool, data: T?) {
        self.success = success
        self.data = data
    }

    private enum CodingKeys: String, CodingKey {
        case success
        case status
        case data
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let successValue = try container.decodeIfPresent(Bool.self, forKey: .success) {
            self.success = successValue
        } else if let statusValue = try container.decodeIfPresent(String.self, forKey: .status) {
            self.success = statusValue.lowercased() == "ok"
        } else {
            throw DecodingError.keyNotFound(
                CodingKeys.success,
                DecodingError.Context(
                    codingPath: container.codingPath,
                    debugDescription: "Expected 'success' boolean or 'status' string in API envelope."
                )
            )
        }
        self.data = try container.decodeIfPresent(T.self, forKey: .data)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(success, forKey: .success)
        try container.encodeIfPresent(data, forKey: .data)
    }
}

extension ApiEnvelope: Equatable where T: Equatable {}

// MARK: - Desktop Navigation

public enum DesktopSection: String, CaseIterable, Identifiable, Sendable, Hashable {
    case ask
    case brief
    case playbooks
    case constellation
    case overview
    case sources
    case privacy
    case hardware
    case agents
    case permissions
    case licenses

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .ask:
            return "Ask Lavania"
        case .brief:
            return "Daily Brief"
        case .playbooks:
            return "Playbooks"
        case .constellation:
            return "Constellation"
        case .overview:
            return "Overview"
        case .sources:
            return "Data Sources"
        case .privacy:
            return "Privacy Firewall"
        case .hardware:
            return "Hardware & Edge"
        case .agents:
            return "Connect Agents"
        case .permissions:
            return "Permissions"
        case .licenses:
            return "Licenses"
        }
    }

    public var systemImage: String {
        switch self {
        case .ask:
            return "sparkles"
        case .brief:
            return "checklist"
        case .playbooks:
            return "book.pages"
        case .constellation:
            return "globe"
        case .overview:
            return "gauge.with.dots.needle.33percent"
        case .sources:
            return "tray.and.arrow.down"
        case .privacy:
            return "shield.lefthalf.filled"
        case .hardware:
            return "cpu"
        case .agents:
            return "link"
        case .permissions:
            return "hand.raised"
        case .licenses:
            return "doc.text"
        }
    }
}

// MARK: - Desktop Control-Plane Payloads

public struct DesktopOverview: Codable, Sendable, Equatable {
    public let daemonRunning: Bool
    public let daemonPid: Int?
    public let daemonVersion: String
    public let captureState: String
    public let capturePaused: Bool
    public let hardware: HardwareProfilePayload
    public let edge: EdgeStatusPayload
    public let privacy: PrivacyStatusPayload
    public let modelCounts: ModelCountsPayload
    public let humanMdPath: String
    public let humanMdExists: Bool
    public let humanMdBytes: Int
    public let permissions: PermissionsPayload

    public init(
        daemonRunning: Bool,
        daemonPid: Int?,
        daemonVersion: String,
        captureState: String,
        capturePaused: Bool,
        hardware: HardwareProfilePayload,
        edge: EdgeStatusPayload,
        privacy: PrivacyStatusPayload,
        modelCounts: ModelCountsPayload,
        humanMdPath: String,
        humanMdExists: Bool,
        humanMdBytes: Int,
        permissions: PermissionsPayload
    ) {
        self.daemonRunning = daemonRunning
        self.daemonPid = daemonPid
        self.daemonVersion = daemonVersion
        self.captureState = captureState
        self.capturePaused = capturePaused
        self.hardware = hardware
        self.edge = edge
        self.privacy = privacy
        self.modelCounts = modelCounts
        self.humanMdPath = humanMdPath
        self.humanMdExists = humanMdExists
        self.humanMdBytes = humanMdBytes
        self.permissions = permissions
    }
}

public struct HardwareProfilePayload: Codable, Sendable, Equatable {
    public let osName: String
    public let arch: String
    public let chipBrand: String
    public let totalRamGb: Double
    public let availableRamGb: Double
    public let diskFreeGb: Double
    public let hasMetal: Bool
    public let hasCuda: Bool
    public let hasNpu: Bool
    public let onAcPower: Bool
    public let memoryPressure: String
    public let tier: String
    public let tierLabel: String
    public let tierOverride: String
    public let edgeModel: String
    public let edgeFastPiiModel: String?
    public let edgeBackend: String
    public let embeddingModel: String?
    public let tier2DefaultMode: String
    public let tier2LocalModel: String?
    public let ramResidentBudgetMb: Int
    public let ramBatchPeakBudgetMb: Int
    public let heavyJobAllowed: Bool
    public let heavyJobAction: String
    public let heavyJobReason: String

    public init(
        osName: String,
        arch: String,
        chipBrand: String,
        totalRamGb: Double,
        availableRamGb: Double,
        diskFreeGb: Double,
        hasMetal: Bool,
        hasCuda: Bool,
        hasNpu: Bool,
        onAcPower: Bool,
        memoryPressure: String,
        tier: String,
        tierLabel: String,
        tierOverride: String,
        edgeModel: String,
        edgeFastPiiModel: String?,
        edgeBackend: String,
        embeddingModel: String?,
        tier2DefaultMode: String,
        tier2LocalModel: String?,
        ramResidentBudgetMb: Int,
        ramBatchPeakBudgetMb: Int,
        heavyJobAllowed: Bool,
        heavyJobAction: String,
        heavyJobReason: String
    ) {
        self.osName = osName
        self.arch = arch
        self.chipBrand = chipBrand
        self.totalRamGb = totalRamGb
        self.availableRamGb = availableRamGb
        self.diskFreeGb = diskFreeGb
        self.hasMetal = hasMetal
        self.hasCuda = hasCuda
        self.hasNpu = hasNpu
        self.onAcPower = onAcPower
        self.memoryPressure = memoryPressure
        self.tier = tier
        self.tierLabel = tierLabel
        self.tierOverride = tierOverride
        self.edgeModel = edgeModel
        self.edgeFastPiiModel = edgeFastPiiModel
        self.edgeBackend = edgeBackend
        self.embeddingModel = embeddingModel
        self.tier2DefaultMode = tier2DefaultMode
        self.tier2LocalModel = tier2LocalModel
        self.ramResidentBudgetMb = ramResidentBudgetMb
        self.ramBatchPeakBudgetMb = ramBatchPeakBudgetMb
        self.heavyJobAllowed = heavyJobAllowed
        self.heavyJobAction = heavyJobAction
        self.heavyJobReason = heavyJobReason
    }
}

public struct EdgeWeightItem: Codable, Sendable, Equatable, Identifiable {
    public let modelId: String
    public let backend: String
    public let filename: String
    public let sizeHintMb: Double
    public let downloaded: Bool
    public let localPath: String?

    public var id: String { "\(backend):\(modelId):\(filename)" }

    public init(
        modelId: String,
        backend: String,
        filename: String,
        sizeHintMb: Double,
        downloaded: Bool,
        localPath: String?
    ) {
        self.modelId = modelId
        self.backend = backend
        self.filename = filename
        self.sizeHintMb = sizeHintMb
        self.downloaded = downloaded
        self.localPath = localPath
    }
}

public struct EdgeStatusPayload: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let running: Bool
    public let healthy: Bool
    public let backend: String
    public let modelId: String
    public let loopbackUrl: String
    public let pid: Int?
    public let rssMb: Double?
    public let latencyMs: Double?
    public let idleEvictSeconds: Int?
    public let weightsDownloaded: Bool
    public let catalog: [EdgeWeightItem]

    public init(
        enabled: Bool,
        running: Bool,
        healthy: Bool,
        backend: String,
        modelId: String,
        loopbackUrl: String,
        pid: Int?,
        rssMb: Double?,
        latencyMs: Double?,
        idleEvictSeconds: Int?,
        weightsDownloaded: Bool,
        catalog: [EdgeWeightItem]
    ) {
        self.enabled = enabled
        self.running = running
        self.healthy = healthy
        self.backend = backend
        self.modelId = modelId
        self.loopbackUrl = loopbackUrl
        self.pid = pid
        self.rssMb = rssMb
        self.latencyMs = latencyMs
        self.idleEvictSeconds = idleEvictSeconds
        self.weightsDownloaded = weightsDownloaded
        self.catalog = catalog
    }
}

public struct EdgePullPayload: Codable, Sendable, Equatable {
    public let dryRun: Bool
    public let tier: String
    public let plannedFiles: [String]
    public let downloadedFiles: [String]
    public let verified: Bool
    public let message: String

    public init(
        dryRun: Bool,
        tier: String,
        plannedFiles: [String],
        downloadedFiles: [String],
        verified: Bool,
        message: String
    ) {
        self.dryRun = dryRun
        self.tier = tier
        self.plannedFiles = plannedFiles
        self.downloadedFiles = downloadedFiles
        self.verified = verified
        self.message = message
    }
}

public struct PrivacyStatusPayload: Codable, Sendable, Equatable {
    public let l0Enabled: Bool
    public let l1Enabled: Bool
    public let l2Enabled: Bool
    public let failClosed: Bool
    public let rehydrateHighSensitivity: Bool
    public let vaultTotalEntries: Int
    public let countsByCategory: [String: Int]
    public let countsBySensitivity: [String: Int]
    public let keychainBackend: String

    public init(
        l0Enabled: Bool,
        l1Enabled: Bool,
        l2Enabled: Bool,
        failClosed: Bool,
        rehydrateHighSensitivity: Bool,
        vaultTotalEntries: Int,
        countsByCategory: [String: Int],
        countsBySensitivity: [String: Int],
        keychainBackend: String
    ) {
        self.l0Enabled = l0Enabled
        self.l1Enabled = l1Enabled
        self.l2Enabled = l2Enabled
        self.failClosed = failClosed
        self.rehydrateHighSensitivity = rehydrateHighSensitivity
        self.vaultTotalEntries = vaultTotalEntries
        self.countsByCategory = countsByCategory
        self.countsBySensitivity = countsBySensitivity
        self.keychainBackend = keychainBackend
    }
}

public struct PrivacySpanItem: Codable, Sendable, Equatable, Identifiable {
    public let textPreview: String
    public let category: String
    public let sensitivity: String
    public let start: Int
    public let end: Int

    public var id: String { "\(start)-\(end)-\(category)" }

    public init(
        textPreview: String,
        category: String,
        sensitivity: String,
        start: Int,
        end: Int
    ) {
        self.textPreview = textPreview
        self.category = category
        self.sensitivity = sensitivity
        self.start = start
        self.end = end
    }
}

public struct PrivacyTestPayload: Codable, Sendable, Equatable {
    public let l0MaskedText: String
    public let l0RedactionCount: Int
    public let l0Categories: [String]
    public let l1Spans: [PrivacySpanItem]
    public let l2PseudonymizedText: String
    public let l2TokensAssigned: [String]
    public let ephemeralVaultOnly: Bool

    public init(
        l0MaskedText: String,
        l0RedactionCount: Int,
        l0Categories: [String],
        l1Spans: [PrivacySpanItem],
        l2PseudonymizedText: String,
        l2TokensAssigned: [String],
        ephemeralVaultOnly: Bool
    ) {
        self.l0MaskedText = l0MaskedText
        self.l0RedactionCount = l0RedactionCount
        self.l0Categories = l0Categories
        self.l1Spans = l1Spans
        self.l2PseudonymizedText = l2PseudonymizedText
        self.l2TokensAssigned = l2TokensAssigned
        self.ephemeralVaultOnly = ephemeralVaultOnly
    }
}

public struct PrivacyPurgePayload: Codable, Sendable, Equatable {
    public let purgedEntries: Int
    public let keysRotated: Bool
    public let message: String

    public init(
        purgedEntries: Int,
        keysRotated: Bool,
        message: String
    ) {
        self.purgedEntries = purgedEntries
        self.keysRotated = keysRotated
        self.message = message
    }
}

public struct CaptureTogglePayload: Codable, Sendable, Equatable {
    public let captureState: String
    public let capturePaused: Bool

    public init(captureState: String, capturePaused: Bool) {
        self.captureState = captureState
        self.capturePaused = capturePaused
    }
}

public struct ModelCountsPayload: Codable, Sendable, Equatable {
    public let points: Int
    public let lines: Int
    public let faces: Int
    public let volumes: Int
    public let root: Int
    public let lastBuildAt: String?

    public init(
        points: Int,
        lines: Int,
        faces: Int,
        volumes: Int,
        root: Int,
        lastBuildAt: String?
    ) {
        self.points = points
        self.lines = lines
        self.faces = faces
        self.volumes = volumes
        self.root = root
        self.lastBuildAt = lastBuildAt
    }
}

public struct PermissionsPayload: Codable, Sendable, Equatable {
    public let accessibility: Bool
    public let screenRecording: Bool
    public let ocrReady: Bool
    public let ocrBackend: String
    public let ocrState: String
    public let ocrEnabled: Bool
    public let ocrRuntimeAvailable: Bool
    public let ocrModelsAvailable: Bool
    public let ocrDetail: String

    public init(
        accessibility: Bool,
        screenRecording: Bool,
        ocrReady: Bool,
        ocrBackend: String,
        ocrState: String = "",
        ocrEnabled: Bool? = nil,
        ocrRuntimeAvailable: Bool? = nil,
        ocrModelsAvailable: Bool? = nil,
        ocrDetail: String = ""
    ) {
        self.accessibility = accessibility
        self.screenRecording = screenRecording
        self.ocrReady = ocrReady
        self.ocrBackend = ocrBackend
        self.ocrState = ocrState.isEmpty ? (ocrReady ? "ready" : "unavailable") : ocrState
        self.ocrEnabled = ocrEnabled ?? ocrReady
        self.ocrRuntimeAvailable = ocrRuntimeAvailable ?? (ocrBackend != "unavailable")
        self.ocrModelsAvailable = ocrModelsAvailable ?? ocrReady
        self.ocrDetail = ocrDetail
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let accessibility = try container.decode(Bool.self, forKey: .accessibility)
        let screenRecording = try container.decode(Bool.self, forKey: .screenRecording)
        let ocrReady = try container.decode(Bool.self, forKey: .ocrReady)
        let ocrBackend = try container.decode(String.self, forKey: .ocrBackend)
        let ocrState = try container.decodeIfPresent(String.self, forKey: .ocrState) ?? ""
        let ocrEnabled = try container.decodeIfPresent(Bool.self, forKey: .ocrEnabled)
        let ocrRuntimeAvailable = try container.decodeIfPresent(Bool.self, forKey: .ocrRuntimeAvailable)
        let ocrModelsAvailable = try container.decodeIfPresent(Bool.self, forKey: .ocrModelsAvailable)
        let ocrDetail = try container.decodeIfPresent(String.self, forKey: .ocrDetail) ?? ""
        self.init(
            accessibility: accessibility,
            screenRecording: screenRecording,
            ocrReady: ocrReady,
            ocrBackend: ocrBackend,
            ocrState: ocrState,
            ocrEnabled: ocrEnabled,
            ocrRuntimeAvailable: ocrRuntimeAvailable,
            ocrModelsAvailable: ocrModelsAvailable,
            ocrDetail: ocrDetail
        )
    }
}

public struct MCPClientItem: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let detected: Bool
    public let installed: Bool
    public let configPath: String?
    public let statusDetail: String

    public init(
        id: String,
        name: String,
        detected: Bool,
        installed: Bool,
        configPath: String?,
        statusDetail: String
    ) {
        self.id = id
        self.name = name
        self.detected = detected
        self.installed = installed
        self.configPath = configPath
        self.statusDetail = statusDetail
    }
}

public struct MCPClientsPayload: Codable, Sendable, Equatable {
    public let clients: [MCPClientItem]
    public let genericConfigJson: String

    public init(clients: [MCPClientItem], genericConfigJson: String) {
        self.clients = clients
        self.genericConfigJson = genericConfigJson
    }
}

public struct MCPInstallPayload: Codable, Sendable, Equatable {
    public let clientId: String
    public let installed: Bool
    public let verified: Bool
    public let message: String
    public let configPath: String?

    public init(
        clientId: String,
        installed: Bool,
        verified: Bool,
        message: String,
        configPath: String?
    ) {
        self.clientId = clientId
        self.installed = installed
        self.verified = verified
        self.message = message
        self.configPath = configPath
    }
}

public struct ModelBuildPayload: Codable, Sendable, Equatable {
    public let started: Bool
    public let message: String

    public init(started: Bool, message: String) {
        self.started = started
        self.message = message
    }
}

public struct BrowserBootstrapPayload: Codable, Sendable, Equatable {
    public let bootstrapUrl: String
    public let expiresInSeconds: Int?

    public init(bootstrapUrl: String, expiresInSeconds: Int? = nil) {
        self.bootstrapUrl = bootstrapUrl
        self.expiresInSeconds = expiresInSeconds
    }
}

// MARK: - Wave 1 Pillar 1: Ask Lavania Payloads

public struct AskCitation: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let evidenceId: String?
    public let sourceType: String
    public let appName: String?
    public let windowTitle: String?
    public let urlDomain: String?
    public let speaker: String?
    public let timestamp: String?
    public let title: String
    public let quote: String
    public let excerpt: String?
    public let isDirectEvidence: Bool

    public var resolvedEvidenceId: String? {
        if let evidenceId {
            let trimmed = evidenceId.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        let trimmedId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedId.contains(":") {
            return trimmedId
        }
        return nil
    }

    public var resolvedExcerpt: String {
        if let excerpt {
            let trimmed = excerpt.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return quote
    }

    public init(
        id: String,
        sourceType: String,
        appName: String? = nil,
        timestamp: String? = nil,
        title: String,
        quote: String,
        isDirectEvidence: Bool = true,
        evidenceId: String? = nil,
        windowTitle: String? = nil,
        urlDomain: String? = nil,
        speaker: String? = nil,
        excerpt: String? = nil
    ) {
        self.id = id
        self.evidenceId = evidenceId
        self.sourceType = sourceType
        self.appName = appName
        self.windowTitle = windowTitle
        self.urlDomain = urlDomain
        self.speaker = speaker
        self.timestamp = timestamp
        self.title = title
        self.quote = quote
        self.excerpt = excerpt
        self.isDirectEvidence = isDirectEvidence
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case evidenceId
        case sourceType
        case appName
        case windowTitle
        case urlDomain
        case speaker
        case timestamp
        case title
        case quote
        case excerpt
        case isDirectEvidence
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let decodedEvidenceId = try container.decodeIfPresent(String.self, forKey: .evidenceId)
        let decodedId = try container.decodeIfPresent(String.self, forKey: .id) ?? decodedEvidenceId ?? ""
        let decodedSourceType = try container.decodeIfPresent(String.self, forKey: .sourceType) ?? "memory"
        let decodedAppName = try container.decodeIfPresent(String.self, forKey: .appName)
        let decodedWindowTitle = try container.decodeIfPresent(String.self, forKey: .windowTitle)
        let decodedUrlDomain = try container.decodeIfPresent(String.self, forKey: .urlDomain)
        let decodedSpeaker = try container.decodeIfPresent(String.self, forKey: .speaker)
        let decodedTimestamp = try container.decodeIfPresent(String.self, forKey: .timestamp)
        let decodedTitle = try container.decodeIfPresent(String.self, forKey: .title) ?? ""
        let decodedExcerpt = try container.decodeIfPresent(String.self, forKey: .excerpt)
        let decodedQuote = try container.decodeIfPresent(String.self, forKey: .quote) ?? decodedExcerpt ?? ""
        let decodedIsDirect = try container.decodeIfPresent(Bool.self, forKey: .isDirectEvidence) ?? true

        self.init(
            id: decodedId,
            sourceType: decodedSourceType,
            appName: decodedAppName,
            timestamp: decodedTimestamp,
            title: decodedTitle,
            quote: decodedQuote,
            isDirectEvidence: decodedIsDirect,
            evidenceId: decodedEvidenceId,
            windowTitle: decodedWindowTitle,
            urlDomain: decodedUrlDomain,
            speaker: decodedSpeaker,
            excerpt: decodedExcerpt
        )
    }
}

public struct CrossDomainLink: Codable, Sendable, Equatable, Identifiable {
    public let kind: String
    public let summary: String
    public let sources: [String]

    public var id: String { "\(kind):\(summary)" }

    public init(kind: String, summary: String, sources: [String]) {
        self.kind = kind
        self.summary = summary
        self.sources = sources
    }
}

public struct AskResponsePayload: Codable, Sendable, Equatable {
    public let answer: String
    public let citations: [AskCitation]
    public let crossDomainLinks: [CrossDomainLink]
    public let mode: String
    public let latencyMs: Double

    public init(
        answer: String,
        citations: [AskCitation],
        crossDomainLinks: [CrossDomainLink],
        mode: String,
        latencyMs: Double
    ) {
        self.answer = answer
        self.citations = citations
        self.crossDomainLinks = crossDomainLinks
        self.mode = mode
        self.latencyMs = latencyMs
    }
}

public struct AskChatTurn: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let question: String
    public let response: AskResponsePayload?
    public let errorMessage: String?
    public let askedAt: Date

    public init(
        id: String = UUID().uuidString,
        question: String,
        response: AskResponsePayload? = nil,
        errorMessage: String? = nil,
        askedAt: Date = Date()
    ) {
        self.id = id
        self.question = question
        self.response = response
        self.errorMessage = errorMessage
        self.askedAt = askedAt
    }
}

// MARK: - Wave 1 Pillar 2: Daily Brief & Auto-List Payloads

public struct AppTimeSlice: Codable, Sendable, Equatable, Identifiable {
    public let appName: String
    public let minutes: Double
    public let sharePct: Double

    public var id: String { appName }

    public init(appName: String, minutes: Double, sharePct: Double) {
        self.appName = appName
        self.minutes = minutes
        self.sharePct = sharePct
    }
}

public struct BriefPayload: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let periodKind: String
    public let periodKey: String
    public let summary: String
    public let accomplishments: [String]
    public let decisions: [String]
    public let blockers: [String]
    public let timeBreakdown: [AppTimeSlice]
    public let citations: [AskCitation]
    public let generatedAt: String
    public let markdown: String

    public init(
        id: String,
        periodKind: String,
        periodKey: String,
        summary: String,
        accomplishments: [String],
        decisions: [String],
        blockers: [String],
        timeBreakdown: [AppTimeSlice],
        citations: [AskCitation],
        generatedAt: String,
        markdown: String
    ) {
        self.id = id
        self.periodKind = periodKind
        self.periodKey = periodKey
        self.summary = summary
        self.accomplishments = accomplishments
        self.decisions = decisions
        self.blockers = blockers
        self.timeBreakdown = timeBreakdown
        self.citations = citations
        self.generatedAt = generatedAt
        self.markdown = markdown
    }
}

public struct AutoListItem: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let title: String
    public let context: String
    public let priority: String
    public let sourceApp: String?
    public let receiptQuote: String?
    public let suggestedAgentPrompt: String
    public let status: String
    public let dueHint: String?
    public let createdAt: String
    public let updatedAt: String

    public init(
        id: String,
        title: String,
        context: String,
        priority: String,
        sourceApp: String? = nil,
        receiptQuote: String? = nil,
        suggestedAgentPrompt: String,
        status: String,
        dueHint: String? = nil,
        createdAt: String,
        updatedAt: String
    ) {
        self.id = id
        self.title = title
        self.context = context
        self.priority = priority
        self.sourceApp = sourceApp
        self.receiptQuote = receiptQuote
        self.suggestedAgentPrompt = suggestedAgentPrompt
        self.status = status
        self.dueHint = dueHint
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

public struct AutoListPayload: Codable, Sendable, Equatable {
    public let items: [AutoListItem]
    public let openCount: Int
    public let doneCount: Int

    public init(items: [AutoListItem], openCount: Int, doneCount: Int) {
        self.items = items
        self.openCount = openCount
        self.doneCount = doneCount
    }
}

public struct AutoListRefreshPayload: Codable, Sendable, Equatable {
    public let added: Int
    public let totalOpen: Int
    public let items: [AutoListItem]

    public init(added: Int, totalOpen: Int, items: [AutoListItem]) {
        self.added = added
        self.totalOpen = totalOpen
        self.items = items
    }
}

// MARK: - Wave 1 Pillar 3: Playbook Hub Payloads

public struct PlaybookItem: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let title: String
    public let description: String
    public let sourceKind: String
    public let enabled: Bool
    public let triggers: [String]
    public let tools: [String]
    public let steps: [String]
    public let expectedOutput: String
    public let troubleshooting: [String]
    public let evidenceCount: Int
    public let updatedAt: String

    public init(
        id: String,
        title: String,
        description: String,
        sourceKind: String,
        enabled: Bool,
        triggers: [String],
        tools: [String],
        steps: [String],
        expectedOutput: String,
        troubleshooting: [String],
        evidenceCount: Int,
        updatedAt: String
    ) {
        self.id = id
        self.title = title
        self.description = description
        self.sourceKind = sourceKind
        self.enabled = enabled
        self.triggers = triggers
        self.tools = tools
        self.steps = steps
        self.expectedOutput = expectedOutput
        self.troubleshooting = troubleshooting
        self.evidenceCount = evidenceCount
        self.updatedAt = updatedAt
    }
}

public struct PlaybooksListPayload: Codable, Sendable, Equatable {
    public let playbooks: [PlaybookItem]
    public let total: Int

    public init(playbooks: [PlaybookItem], total: Int) {
        self.playbooks = playbooks
        self.total = total
    }
}

public struct RedactionReport: Codable, Sendable, Equatable {
    public let redactedCount: Int
    public let categories: [String]
    public let safeToShare: Bool

    public init(redactedCount: Int, categories: [String], safeToShare: Bool) {
        self.redactedCount = redactedCount
        self.categories = categories
        self.safeToShare = safeToShare
    }
}

public struct ShareablePlaybookDocument: Codable, Sendable, Equatable, Identifiable {
    public let schemaVersion: Int
    public let id: String
    public let title: String
    public let description: String
    public let triggers: [String]
    public let tools: [String]
    public let steps: [String]
    public let expectedOutput: String
    public let troubleshooting: [String]
    public let exportedAt: String

    public init(
        schemaVersion: Int = 1,
        id: String,
        title: String,
        description: String,
        triggers: [String],
        tools: [String],
        steps: [String],
        expectedOutput: String,
        troubleshooting: [String],
        exportedAt: String
    ) {
        self.schemaVersion = schemaVersion
        self.id = id
        self.title = title
        self.description = description
        self.triggers = triggers
        self.tools = tools
        self.steps = steps
        self.expectedOutput = expectedOutput
        self.troubleshooting = troubleshooting
        self.exportedAt = exportedAt
    }

    public func encodedShareableJSON() throws -> Data {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(self)
    }
}

public struct PlaybookExportPayload: Codable, Sendable, Equatable {
    public let playbook: ShareablePlaybookDocument
    public let redactionReport: RedactionReport

    public init(playbook: ShareablePlaybookDocument, redactionReport: RedactionReport) {
        self.playbook = playbook
        self.redactionReport = redactionReport
    }
}

public struct PlaybookImportPayload: Codable, Sendable, Equatable {
    public let playbook: PlaybookItem
    public let redactionReport: RedactionReport

    public init(playbook: PlaybookItem, redactionReport: RedactionReport) {
        self.playbook = playbook
        self.redactionReport = redactionReport
    }
}

// MARK: - Wave 1 Pillar 4: Data Sources & Calendar Payloads

public struct ObsidianVaultInfo: Codable, Sendable, Equatable, Identifiable {
    public let name: String
    public let path: String
    public let markdownFiles: Int
    public let imported: Bool

    public var id: String { path }

    public init(name: String, path: String, markdownFiles: Int, imported: Bool) {
        self.name = name
        self.path = path
        self.markdownFiles = markdownFiles
        self.imported = imported
    }
}

public struct DataSourcesPayload: Codable, Sendable, Equatable {
    public let obsidianVaults: [ObsidianVaultInfo]
    public let notionDetected: Bool
    public let notionImportCount: Int
    public let totalImportedDocs: Int
    public let calendarPermission: String
    public let calendarEventsCount: Int
    public let calendarLastSyncedAt: String?
    public let healthEventsCount: Int
    public let iosCompanionConnected: Bool
    public let iosCompanionEventsCount: Int

    public init(
        obsidianVaults: [ObsidianVaultInfo],
        notionDetected: Bool,
        notionImportCount: Int,
        totalImportedDocs: Int,
        calendarPermission: String,
        calendarEventsCount: Int,
        calendarLastSyncedAt: String?,
        healthEventsCount: Int,
        iosCompanionConnected: Bool,
        iosCompanionEventsCount: Int
    ) {
        self.obsidianVaults = obsidianVaults
        self.notionDetected = notionDetected
        self.notionImportCount = notionImportCount
        self.totalImportedDocs = totalImportedDocs
        self.calendarPermission = calendarPermission
        self.calendarEventsCount = calendarEventsCount
        self.calendarLastSyncedAt = calendarLastSyncedAt
        self.healthEventsCount = healthEventsCount
        self.iosCompanionConnected = iosCompanionConnected
        self.iosCompanionEventsCount = iosCompanionEventsCount
    }
}

public struct SourceImportPayload: Codable, Sendable, Equatable {
    public let sourceKind: String
    public let path: String
    public let importedFiles: Int
    public let skippedFiles: Int
    public let message: String

    public init(
        sourceKind: String,
        path: String,
        importedFiles: Int,
        skippedFiles: Int,
        message: String
    ) {
        self.sourceKind = sourceKind
        self.path = path
        self.importedFiles = importedFiles
        self.skippedFiles = skippedFiles
        self.message = message
    }
}

public struct CalendarSyncPayload: Codable, Sendable, Equatable {
    public let syncedCount: Int
    public let totalEvents: Int
    public let permissionStatus: String
    public let redactedNotesCount: Int
    public let syncedAt: String

    public init(
        syncedCount: Int,
        totalEvents: Int,
        permissionStatus: String,
        redactedNotesCount: Int,
        syncedAt: String
    ) {
        self.syncedCount = syncedCount
        self.totalEvents = totalEvents
        self.permissionStatus = permissionStatus
        self.redactedNotesCount = redactedNotesCount
        self.syncedAt = syncedAt
    }
}

// MARK: - Wave 2 Pillar 1: Scoped MCP Access Control & Knock-to-Ask Payloads

public struct AgentAccessPolicy: Codable, Sendable, Equatable, Identifiable {
    public let agentId: String
    public let displayName: String
    public let hasToken: Bool
    public let status: String
    public let allowedDomains: [String]
    public let allowReceipts: Bool
    public let allowWrites: Bool
    public let maxLookbackDays: Int?
    public let knockPolicy: String
    public let expiresAt: String?
    public let lastUsedAt: String?
    public let createdAt: String
    public let updatedAt: String

    public var id: String { agentId }

    public init(
        agentId: String,
        displayName: String,
        hasToken: Bool,
        status: String,
        allowedDomains: [String],
        allowReceipts: Bool,
        allowWrites: Bool,
        maxLookbackDays: Int? = nil,
        knockPolicy: String,
        expiresAt: String? = nil,
        lastUsedAt: String? = nil,
        createdAt: String,
        updatedAt: String
    ) {
        self.agentId = agentId
        self.displayName = displayName
        self.hasToken = hasToken
        self.status = status
        self.allowedDomains = allowedDomains
        self.allowReceipts = allowReceipts
        self.allowWrites = allowWrites
        self.maxLookbackDays = maxLookbackDays
        self.knockPolicy = knockPolicy
        self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

public struct AgentPoliciesPayload: Codable, Sendable, Equatable {
    public let policies: [AgentAccessPolicy]

    public init(policies: [AgentAccessPolicy]) {
        self.policies = policies
    }
}

public struct AgentPolicySinglePayload: Codable, Sendable, Equatable {
    public let policy: AgentAccessPolicy

    public init(policy: AgentAccessPolicy) {
        self.policy = policy
    }
}

public struct AgentTokenIssuePayload: Codable, Sendable, Equatable {
    public let agentId: String
    public let token: String
    public let policy: AgentAccessPolicy
    public let warning: String

    public init(
        agentId: String,
        token: String,
        policy: AgentAccessPolicy,
        warning: String
    ) {
        self.agentId = agentId
        self.token = token
        self.policy = policy
        self.warning = warning
    }
}

public struct KnockRequest: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let agentId: String
    public let agentName: String
    public let toolName: String
    public let requestedDomain: String
    public let queryPreview: String
    public let status: String
    public let createdAt: String
    public let expiresAt: String
    public let decidedAt: String?
    public let remainingSeconds: Double

    public init(
        id: String,
        agentId: String,
        agentName: String,
        toolName: String,
        requestedDomain: String,
        queryPreview: String,
        status: String,
        createdAt: String,
        expiresAt: String,
        decidedAt: String? = nil,
        remainingSeconds: Double
    ) {
        self.id = id
        self.agentId = agentId
        self.agentName = agentName
        self.toolName = toolName
        self.requestedDomain = requestedDomain
        self.queryPreview = queryPreview
        self.status = status
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.decidedAt = decidedAt
        self.remainingSeconds = remainingSeconds
    }
}

public struct KnockSinglePayload: Codable, Sendable, Equatable {
    public let knock: KnockRequest

    public init(knock: KnockRequest) {
        self.knock = knock
    }
}

public struct KnocksPayload: Codable, Sendable, Equatable {
    public let pending: [KnockRequest]
    public let recent: [KnockRequest]

    public init(pending: [KnockRequest], recent: [KnockRequest]) {
        self.pending = pending
        self.recent = recent
    }
}

public struct AccessAuditEntry: Codable, Sendable, Equatable, Identifiable {
    public let id: Int
    public let timestamp: String
    public let agentId: String
    public let toolName: String
    public let domain: String
    public let decision: String
    public let knockId: String?
    public let detail: String?

    public init(
        id: Int,
        timestamp: String,
        agentId: String,
        toolName: String,
        domain: String,
        decision: String,
        knockId: String? = nil,
        detail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.agentId = agentId
        self.toolName = toolName
        self.domain = domain
        self.decision = decision
        self.knockId = knockId
        self.detail = detail
    }
}

public struct AccessAuditPayload: Codable, Sendable, Equatable {
    public let entries: [AccessAuditEntry]

    public init(entries: [AccessAuditEntry]) {
        self.entries = entries
    }
}

// MARK: - Wave 2 Pillar 2: Portable Encrypted Vault & Folder Export Payloads

public struct VaultExportResult: Codable, Sendable, Equatable {
    public let bundlePath: String
    public let bytes: Int
    public let sha256: String
    public let fileCount: Int
    public let includesVaultKeys: Bool
    public let excludedSecrets: [String]
    public let createdAt: String

    public init(
        bundlePath: String,
        bytes: Int,
        sha256: String,
        fileCount: Int,
        includesVaultKeys: Bool,
        excludedSecrets: [String],
        createdAt: String
    ) {
        self.bundlePath = bundlePath
        self.bytes = bytes
        self.sha256 = sha256
        self.fileCount = fileCount
        self.includesVaultKeys = includesVaultKeys
        self.excludedSecrets = excludedSecrets
        self.createdAt = createdAt
    }
}

public struct ReadableFolderExportResult: Codable, Sendable, Equatable {
    public let destinationDir: String
    public let fileCount: Int
    public let playbooksExported: Int
    public let redactionsApplied: Int
    public let message: String

    public init(
        destinationDir: String,
        fileCount: Int,
        playbooksExported: Int,
        redactionsApplied: Int,
        message: String
    ) {
        self.destinationDir = destinationDir
        self.fileCount = fileCount
        self.playbooksExported = playbooksExported
        self.redactionsApplied = redactionsApplied
        self.message = message
    }
}

public struct VaultVerifyResult: Codable, Sendable, Equatable {
    public let valid: Bool
    public let bundlePath: String
    public let schemaVersion: Int
    public let lavaniaVersion: String
    public let createdAt: String
    public let fileCount: Int
    public let includesVaultKeys: Bool
    public let verifiedFiles: [String]

    public init(
        valid: Bool,
        bundlePath: String,
        schemaVersion: Int,
        lavaniaVersion: String,
        createdAt: String,
        fileCount: Int,
        includesVaultKeys: Bool,
        verifiedFiles: [String]
    ) {
        self.valid = valid
        self.bundlePath = bundlePath
        self.schemaVersion = schemaVersion
        self.lavaniaVersion = lavaniaVersion
        self.createdAt = createdAt
        self.fileCount = fileCount
        self.includesVaultKeys = includesVaultKeys
        self.verifiedFiles = verifiedFiles
    }
}

public struct VaultRestoreResult: Codable, Sendable, Equatable {
    public let restored: Bool
    public let targetRoot: String
    public let fileCount: Int
    public let vaultKeysRestored: Bool
    public let pseudonymRowsVerified: Int
    public let backupPath: String?
    public let message: String

    public init(
        restored: Bool,
        targetRoot: String,
        fileCount: Int,
        vaultKeysRestored: Bool,
        pseudonymRowsVerified: Int,
        backupPath: String? = nil,
        message: String
    ) {
        self.restored = restored
        self.targetRoot = targetRoot
        self.fileCount = fileCount
        self.vaultKeysRestored = vaultKeysRestored
        self.pseudonymRowsVerified = pseudonymRowsVerified
        self.backupPath = backupPath
        self.message = message
    }
}

// MARK: - Wave 3 Polish: Onboarding, Agent CLI, Privacy Guard, Evidence & Local Audio DTOs

public struct OnboardingStateDTO: Codable, Sendable, Equatable {
    public let completed: Bool
    public let completedAt: String?
    public let skippedCloudSetup: Bool
    public let firstAskCompleted: Bool
    public let shimInstalled: Bool
    public let hardwareSummary: String
    public let accessibilityGranted: Bool
    public let edgeReady: Bool
    public let captureRunning: Bool

    public init(
        completed: Bool,
        completedAt: String? = nil,
        skippedCloudSetup: Bool = true,
        firstAskCompleted: Bool = false,
        shimInstalled: Bool = false,
        hardwareSummary: String = "",
        accessibilityGranted: Bool = false,
        edgeReady: Bool = false,
        captureRunning: Bool = false
    ) {
        self.completed = completed
        self.completedAt = completedAt
        self.skippedCloudSetup = skippedCloudSetup
        self.firstAskCompleted = firstAskCompleted
        self.shimInstalled = shimInstalled
        self.hardwareSummary = hardwareSummary
        self.accessibilityGranted = accessibilityGranted
        self.edgeReady = edgeReady
        self.captureRunning = captureRunning
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let completed = try container.decode(Bool.self, forKey: .completed)
        let completedAt = try container.decodeIfPresent(String.self, forKey: .completedAt)
        let skippedCloudSetup = try container.decodeIfPresent(Bool.self, forKey: .skippedCloudSetup) ?? true
        let firstAskCompleted = try container.decodeIfPresent(Bool.self, forKey: .firstAskCompleted) ?? false
        let shimInstalled = try container.decodeIfPresent(Bool.self, forKey: .shimInstalled) ?? false
        let hardwareSummary = try container.decodeIfPresent(String.self, forKey: .hardwareSummary) ?? ""
        let accessibilityGranted = try container.decodeIfPresent(Bool.self, forKey: .accessibilityGranted) ?? false
        let edgeReady = try container.decodeIfPresent(Bool.self, forKey: .edgeReady) ?? false
        let captureRunning = try container.decodeIfPresent(Bool.self, forKey: .captureRunning) ?? false

        self.init(
            completed: completed,
            completedAt: completedAt,
            skippedCloudSetup: skippedCloudSetup,
            firstAskCompleted: firstAskCompleted,
            shimInstalled: shimInstalled,
            hardwareSummary: hardwareSummary,
            accessibilityGranted: accessibilityGranted,
            edgeReady: edgeReady,
            captureRunning: captureRunning
        )
    }
}

public struct AgentCliShimResultDTO: Codable, Sendable, Equatable {
    public let installed: Bool
    public let shimPath: String
    public let claudeMdSnippet: String
    public let cursorRulesSnippet: String
    public let raycastScript: String

    public init(
        installed: Bool,
        shimPath: String,
        claudeMdSnippet: String,
        cursorRulesSnippet: String,
        raycastScript: String
    ) {
        self.installed = installed
        self.shimPath = shimPath
        self.claudeMdSnippet = claudeMdSnippet
        self.cursorRulesSnippet = cursorRulesSnippet
        self.raycastScript = raycastScript
    }
}

public struct PrivacyGuardPresetCountsDTO: Codable, Sendable, Equatable {
    public let passwordManagers: Int
    public let bankingFinance: Int
    public let privateBrowsingPatterns: Int

    public init(
        passwordManagers: Int,
        bankingFinance: Int,
        privateBrowsingPatterns: Int
    ) {
        self.passwordManagers = passwordManagers
        self.bankingFinance = bankingFinance
        self.privateBrowsingPatterns = privateBrowsingPatterns
    }
}

public struct PrivacyGuardSkipStatsDTO: Codable, Sendable, Equatable {
    public let skippedPrivateBrowsing: Int
    public let skippedCategory: Int
    public let skippedCustom: Int
    public let totalSkipped: Int

    public init(
        skippedPrivateBrowsing: Int,
        skippedCategory: Int,
        skippedCustom: Int,
        totalSkipped: Int
    ) {
        self.skippedPrivateBrowsing = skippedPrivateBrowsing
        self.skippedCategory = skippedCategory
        self.skippedCustom = skippedCustom
        self.totalSkipped = totalSkipped
    }
}

public struct StorageUsageReportDTO: Codable, Sendable, Equatable {
    public let capturesBytes: Int
    public let screenshotsBytes: Int
    public let audioBytes: Int
    public let indexDbBytes: Int
    public let memoryBytes: Int
    public let modelsBytes: Int
    public let totalManagedBytes: Int
    public let quotaBytes: Int
    public let utilizationPct: Double

    public init(
        capturesBytes: Int,
        screenshotsBytes: Int,
        audioBytes: Int,
        indexDbBytes: Int,
        memoryBytes: Int,
        modelsBytes: Int,
        totalManagedBytes: Int,
        quotaBytes: Int,
        utilizationPct: Double
    ) {
        self.capturesBytes = capturesBytes
        self.screenshotsBytes = screenshotsBytes
        self.audioBytes = audioBytes
        self.indexDbBytes = indexDbBytes
        self.memoryBytes = memoryBytes
        self.modelsBytes = modelsBytes
        self.totalManagedBytes = totalManagedBytes
        self.quotaBytes = quotaBytes
        self.utilizationPct = utilizationPct
    }
}

public struct PrivacyGuardStateDTO: Codable, Sendable, Equatable {
    public let excludePrivateBrowsing: Bool
    public let excludePasswordManagers: Bool
    public let excludeBankingFinance: Bool
    public let excludedApps: [String]
    public let excludedDomains: [String]
    public let maxStorageGb: Double
    public let retentionDays: Int
    public let autoPruneEnabled: Bool
    public let presetCounts: PrivacyGuardPresetCountsDTO
    public let skipStats: PrivacyGuardSkipStatsDTO
    public let storage: StorageUsageReportDTO

    public init(
        excludePrivateBrowsing: Bool,
        excludePasswordManagers: Bool,
        excludeBankingFinance: Bool,
        excludedApps: [String],
        excludedDomains: [String],
        maxStorageGb: Double,
        retentionDays: Int,
        autoPruneEnabled: Bool,
        presetCounts: PrivacyGuardPresetCountsDTO,
        skipStats: PrivacyGuardSkipStatsDTO,
        storage: StorageUsageReportDTO
    ) {
        self.excludePrivateBrowsing = excludePrivateBrowsing
        self.excludePasswordManagers = excludePasswordManagers
        self.excludeBankingFinance = excludeBankingFinance
        self.excludedApps = excludedApps
        self.excludedDomains = excludedDomains
        self.maxStorageGb = maxStorageGb
        self.retentionDays = retentionDays
        self.autoPruneEnabled = autoPruneEnabled
        self.presetCounts = presetCounts
        self.skipStats = skipStats
        self.storage = storage
    }
}

public struct StoragePruneResultDTO: Codable, Sendable, Equatable {
    public let dryRun: Bool
    public let deletedFiles: Int
    public let freedBytes: Int
    public let remainingBytes: Int

    public init(
        dryRun: Bool,
        deletedFiles: Int,
        freedBytes: Int,
        remainingBytes: Int
    ) {
        self.dryRun = dryRun
        self.deletedFiles = deletedFiles
        self.freedBytes = freedBytes
        self.remainingBytes = remainingBytes
    }
}

public struct TimelineEventDTO: Codable, Sendable, Equatable, Identifiable {
    public let evidenceId: String
    public let sourceType: String
    public let timestamp: String?
    public let appName: String?
    public let windowTitle: String?
    public let urlDomain: String?
    public let summary: String
    public let excerpt: String

    public var id: String { evidenceId }

    public init(
        evidenceId: String,
        sourceType: String,
        timestamp: String? = nil,
        appName: String? = nil,
        windowTitle: String? = nil,
        urlDomain: String? = nil,
        summary: String,
        excerpt: String
    ) {
        self.evidenceId = evidenceId
        self.sourceType = sourceType
        self.timestamp = timestamp
        self.appName = appName
        self.windowTitle = windowTitle
        self.urlDomain = urlDomain
        self.summary = summary
        self.excerpt = excerpt
    }
}

public struct EvidenceContextDTO: Codable, Sendable, Equatable, Identifiable {
    public let evidenceId: String
    public let sourceType: String
    public let timestamp: String?
    public let appName: String?
    public let windowTitle: String?
    public let urlDomain: String?
    public let speaker: String?
    public let title: String
    public let excerpt: String
    public let surroundingEvents: [TimelineEventDTO]

    public var id: String { evidenceId }

    public init(
        evidenceId: String,
        sourceType: String,
        timestamp: String? = nil,
        appName: String? = nil,
        windowTitle: String? = nil,
        urlDomain: String? = nil,
        speaker: String? = nil,
        title: String,
        excerpt: String,
        surroundingEvents: [TimelineEventDTO]
    ) {
        self.evidenceId = evidenceId
        self.sourceType = sourceType
        self.timestamp = timestamp
        self.appName = appName
        self.windowTitle = windowTitle
        self.urlDomain = urlDomain
        self.speaker = speaker
        self.title = title
        self.excerpt = excerpt
        self.surroundingEvents = surroundingEvents
    }
}

public struct LocalAudioStatusDTO: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let activeEngine: String
    public let availableEngines: [String]
    public let recommendedModel: String
    public let vadEnabled: Bool
    public let transcriptCount: Int
    public let totalDurationSeconds: Double

    public init(
        enabled: Bool,
        activeEngine: String,
        availableEngines: [String],
        recommendedModel: String,
        vadEnabled: Bool,
        transcriptCount: Int,
        totalDurationSeconds: Double
    ) {
        self.enabled = enabled
        self.activeEngine = activeEngine
        self.availableEngines = availableEngines
        self.recommendedModel = recommendedModel
        self.vadEnabled = vadEnabled
        self.transcriptCount = transcriptCount
        self.totalDurationSeconds = totalDurationSeconds
    }
}

public struct AudioTranscriptDTO: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let sessionId: String
    public let startedAt: String
    public let endedAt: String
    public let sourceKind: String
    public let title: String
    public let speaker: String
    public let language: String
    public let transcriptText: String
    public let engine: String
    public let confidence: Double
    public let durationSeconds: Double
    public let createdAt: String

    public init(
        id: String,
        sessionId: String,
        startedAt: String,
        endedAt: String,
        sourceKind: String,
        title: String,
        speaker: String,
        language: String,
        transcriptText: String,
        engine: String,
        confidence: Double,
        durationSeconds: Double,
        createdAt: String
    ) {
        self.id = id
        self.sessionId = sessionId
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.sourceKind = sourceKind
        self.title = title
        self.speaker = speaker
        self.language = language
        self.transcriptText = transcriptText
        self.engine = engine
        self.confidence = confidence
        self.durationSeconds = durationSeconds
        self.createdAt = createdAt
    }
}

public struct AudioImportResultDTO: Codable, Sendable, Equatable {
    public let sessionId: String
    public let engine: String
    public let insertedCount: Int
    public let durationSeconds: Double
    public let transcripts: [AudioTranscriptDTO]

    public init(
        sessionId: String,
        engine: String,
        insertedCount: Int,
        durationSeconds: Double,
        transcripts: [AudioTranscriptDTO]
    ) {
        self.sessionId = sessionId
        self.engine = engine
        self.insertedCount = insertedCount
        self.durationSeconds = durationSeconds
        self.transcripts = transcripts
    }
}

public struct AudioTranscriptsPayload: Codable, Sendable, Equatable {
    public let transcripts: [AudioTranscriptDTO]

    public init(transcripts: [AudioTranscriptDTO]) {
        self.transcripts = transcripts
    }
}

public struct AudioTranscriptDeletePayload: Codable, Sendable, Equatable {
    public let deleted: Bool
    public let id: String

    public init(deleted: Bool, id: String) {
        self.deleted = deleted
        self.id = id
    }
}
