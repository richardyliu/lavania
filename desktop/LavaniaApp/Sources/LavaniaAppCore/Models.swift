import Foundation

// MARK: - API Response Envelope

public struct ApiEnvelope<T: Codable & Sendable>: Codable, Sendable {
    public let success: Bool
    public let data: T?

    public init(success: Bool, data: T?) {
        self.success = success
        self.data = data
    }
}

extension ApiEnvelope: Equatable where T: Equatable {}

// MARK: - Desktop Navigation

public enum DesktopSection: String, CaseIterable, Identifiable, Sendable, Hashable {
    case overview
    case constellation
    case privacy
    case hardware
    case agents
    case permissions
    case licenses

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview:
            return "Overview"
        case .constellation:
            return "Constellation"
        case .privacy:
            return "Privacy Firewall"
        case .hardware:
            return "Hardware & Edge"
        case .agents:
            return "Agents & MCP"
        case .permissions:
            return "Permissions"
        case .licenses:
            return "Licenses"
        }
    }

    public var systemImage: String {
        switch self {
        case .overview:
            return "square.grid.2x2"
        case .constellation:
            return "sparkles"
        case .privacy:
            return "lock.shield"
        case .hardware:
            return "cpu"
        case .agents:
            return "point.3.connected.trianglepath.dotted"
        case .permissions:
            return "checkmark.shield"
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

    public init(
        accessibility: Bool,
        screenRecording: Bool,
        ocrReady: Bool,
        ocrBackend: String
    ) {
        self.accessibility = accessibility
        self.screenRecording = screenRecording
        self.ocrReady = ocrReady
        self.ocrBackend = ocrBackend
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
