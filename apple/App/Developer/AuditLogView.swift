#if os(macOS)
import DesignKit
import SwiftUI
import VaultKit

/// The audit log of the SSH agent and the MCP server, newest first, verified before it is shown. A log
/// that no longer verifies shows nothing and offers to archive it and start a new one.
struct AuditLogView: View {
    @Environment(AppModel.self) private var model
    @State private var report: FfiAuditReport?
    @State private var errorMessage: String?
    /// Pushed inside the Réglages popup, where the window's toolbar (and its back button) is hidden.
    @Environment(\.rxMacSettingsPage) private var inRXPage
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Group {
            if let report, let problem = report.problem {
                ContentUnavailableView {
                    Label("developer.logRefused", systemImage: "exclamationmark.shield")
                } description: {
                    Text("developer.logNoLongerVerifies \(problem)")
                } actions: {
                    Button("developer.archiveAndStartOver") { Task { await rotate() } }
                }
            } else if let report, report.entries.isEmpty {
                ContentUnavailableView(
                    "Journal vide", systemImage: "list.bullet.rectangle",
                    description: Text("developer.sshSignaturesAndMcp"))
            } else if let report {
                Table(report.entries) {
                    TableColumn("Date") { e in Text(Self.date(e.time)) }
                        .width(min: 120, ideal: 140)
                    TableColumn("Service") { e in Text(verbatim: Self.service(e.surface)) }
                        .width(52)
                    TableColumn("Client", value: \.client)
                    TableColumn("Action", value: \.action)
                    TableColumn("Cible") { e in Text([e.vault, e.item, e.field].compactMap { $0 }.joined(separator: " › ")) }
                    TableColumn("Décision") { e in
                        Text(verbatim: e.outcome == "ok" ? e.decision : "\(e.decision), \(e.outcome)")
                            .foregroundStyle(e.decision == "denied" || e.outcome != "ok"
                                ? Theme.RX.Palette.warning.color : Color.primary)
                    }
                    // Where the answer was given: this Mac or an iPhone, empty for older lines.
                    TableColumn("Origine") { e in Text(model.developer.originLabel(e.approvedOn)) }
                        .width(min: 80, ideal: 130)
                }
                .accessibilityIdentifier("audit.table")
            } else if let errorMessage {
                ContentUnavailableView(errorMessage, systemImage: "exclamationmark.triangle")
            } else {
                ProgressView()
            }
        }
        .navigationTitle("developer.auditLog")
        // The popup hides the window's toolbar: without this bar the log had no way back.
        .safeAreaInset(edge: .top, spacing: 0) {
            if inRXPage { RXMacSettingsBackBar { dismiss() } }
        }
        .safeAreaInset(edge: .bottom) {
            if let report, report.unsealedTail {
                Text("developer.lastLinesNotSealed")
                    .font(.footnote)
                    .padding(Theme.Space.s)
            }
        }
        .task(id: model.developer.revision) { await load() }
    }

    private func load() async {
        do {
            report = try await model.session.auditReport(dataDirectory: model.developer.dataDirectory)
            errorMessage = nil
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
    }

    private func rotate() async {
        try? await model.session.rotateAuditLog(dataDirectory: model.developer.dataDirectory)
        await load()
    }

    /// The two servers write their names in lower case.
    private static func service(_ surface: String) -> String {
        switch surface {
        case "ssh": "SSH"
        case "mcp": "MCP"
        default: surface
        }
    }

    private static func date(_ rfc3339: String) -> String {
        guard let date = try? Date(rfc3339, strategy: .iso8601) else { return rfc3339 }
        return date.formatted(date: .abbreviated, time: .standard)
    }
}

extension FfiAuditEntry: @retroactive Identifiable {
    public var id: UInt64 { seq }
}
#endif
