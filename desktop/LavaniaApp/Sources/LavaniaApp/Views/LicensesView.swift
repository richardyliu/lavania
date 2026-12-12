import Foundation
import SwiftUI

struct LicensesView: View {
    private enum LicenseDocument: String, CaseIterable, Identifiable {
        case notice = "NOTICE"
        case thirdParty = "THIRD_PARTY_NOTICES"
        case license = "LICENSE"

        var id: String { rawValue }

        var title: String {
            switch self {
            case .notice:
                return "NOTICE"
            case .thirdParty:
                return "Third-Party Notices"
            case .license:
                return "Apache-2.0 License"
            }
        }
    }

    @State private var selectedDocument: LicenseDocument = .thirdParty
    @State private var documentText: String = ""
    @State private var resolvedSourcePath: String?
    @State private var copiedDocument = false

    private let summaryColumns = [
        GridItem(.adaptive(minimum: 260, maximum: 420), spacing: 14)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LavaniaTheme.sectionSpacing) {
                SectionHeader(
                    title: "Licenses & Attribution",
                    subtitle: "Commercial Compliance, Upstream Open-Source Notices, and Model Weight Terms"
                ) {
                    PillTag(text: "Zero GPL / AGPL", systemImage: "checkmark.seal.fill", tint: .green)
                }

                attributionSummaryGrid

                documentViewerCard
            }
            .padding(LavaniaTheme.pagePadding)
        }
        .onAppear {
            loadSelectedDocument()
        }
        .onChange(of: selectedDocument) { _, _ in
            loadSelectedDocument()
        }
    }

    private var attributionSummaryGrid: some View {
        LazyVGrid(columns: summaryColumns, spacing: 14) {
            attributionCard(
                title: "Lavania & Persome Runtime",
                licenseBadge: "Apache-2.0",
                badgeTint: .green,
                summary: "Derived from Intuition-Lab/personal-model (Persome Runtime, Copyright 2026 Persome) under the Apache License, Version 2.0."
            )

            attributionCard(
                title: "OpenChronicle & three.js",
                licenseBadge: "MIT License",
                badgeTint: .green,
                summary: "Incorporates foundational components from Einsia/OpenChronicle and the three.js WebGL renderer under the MIT License."
            )

            attributionCard(
                title: "PaddleOCR PP-OCRv6",
                licenseBadge: "Apache-2.0",
                badgeTint: .green,
                summary: "On-device multilingual OCR weights from PaddlePaddle/PaddleOCR, licensed under the Apache License, Version 2.0."
            )

            attributionCard(
                title: "Liquid AI LFM2 / LFM2.5",
                licenseBadge: "LFM Open License v1.0",
                badgeTint: .accentColor,
                summary: "Free commercial tier below $10M USD annual revenue. Enterprise license required at or above $10M USD, or substitute Apache-2.0/MIT models via EdgeModelProvider."
            )
        }
    }

    private func attributionCard(
        title: String,
        licenseBadge: String,
        badgeTint: Color,
        summary: String
    ) -> some View {
        SurfaceCard(title: title) {
            PillTag(text: licenseBadge, tint: badgeTint)
        } content: {
            Text(summary)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var documentViewerCard: some View {
        SurfaceCard(
            title: "Bundled Legal Notices",
            subtitle: resolvedSourcePath.map { "Loaded from \($0)" } ?? "Bundled attribution notice viewer",
            systemImage: "doc.plaintext"
        ) {
            HStack(spacing: 8) {
                Button {
                    LavaniaTheme.copyToPasteboard(documentText)
                    copiedDocument = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedDocument = false
                    }
                } label: {
                    Label(copiedDocument ? "Copied" : "Copy Text", systemImage: copiedDocument ? "checkmark" : "doc.on.doc")
                }
                .buttonStyle(.bordered)
                .disabled(documentText.isEmpty)
            }
        } content: {
            VStack(alignment: .leading, spacing: 12) {
                Picker("Notice Document", selection: $selectedDocument) {
                    ForEach(LicenseDocument.allCases) { document in
                        Text(document.title).tag(document)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 460)

                ScrollView {
                    Text(documentText)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(14)
                }
                .frame(minHeight: 320, maxHeight: 520)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(LavaniaTheme.codeSurface)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(LavaniaTheme.cardBorder, lineWidth: 1)
                )
            }
        }
    }

    private func loadSelectedDocument() {
        let result = LicenseDocumentLoader.load(filename: selectedDocument.rawValue)
        documentText = result.content
        resolvedSourcePath = result.sourcePath
    }
}

private enum LicenseDocumentLoader {
    struct LoadedDocument {
        let content: String
        let sourcePath: String?
    }

    static func load(filename: String) -> LoadedDocument {
        let candidateURLs = buildCandidateURLs(for: filename)
        for url in candidateURLs {
            if let text = try? String(contentsOf: url, encoding: .utf8), !text.isEmpty {
                return LoadedDocument(content: text, sourcePath: url.path)
            }
        }
        return LoadedDocument(
            content: "Unable to locate bundled legal notice file '\(filename)'. Ensure LICENSE, NOTICE, and THIRD_PARTY_NOTICES are present in Contents/Resources/licenses or the repository root.",
            sourcePath: nil
        )
    }

    private static func buildCandidateURLs(for filename: String) -> [URL] {
        var urls: [URL] = []

        if let resourceURL = Bundle.main.resourceURL {
            urls.append(resourceURL.appendingPathComponent("licenses", isDirectory: true).appendingPathComponent(filename))
            urls.append(resourceURL.appendingPathComponent(filename))
        }

        var walkURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            urls.append(walkURL.appendingPathComponent(filename))
            let parent = walkURL.deletingLastPathComponent()
            if parent.path == walkURL.path {
                break
            }
            walkURL = parent
        }

        let cwdURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        urls.append(cwdURL.appendingPathComponent(filename))
        urls.append(cwdURL.deletingLastPathComponent().appendingPathComponent(filename))

        return urls
    }
}
