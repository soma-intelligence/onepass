#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// A running public session seen from the approver: the time left, the journal (item opened, field
/// copied, never a value) and "Terminer la session". The journal lives in memory until the end.
struct PublicSessionMonitor: View {
    let flow: PairingApproverFlow

    private var journal: [PairingAuditEntry] {
        if case .publicRunning(let journal, _) = flow.state { return journal.reversed() }
        return []
    }

    private var countdown: String {
        let left = Int(flow.remaining.rounded(.up))
        if left >= 60 {
            let minutes = Int((Double(left) / 60).rounded(.up))
            return String(localized: "pairing.endsInMin \(minutes)")
        }
        return String(localized: "pairing.endsInS \(left)")
    }

    var body: some View {
        Form {
            Section {
                Text(countdown)
                    .font(.headline)
                    .monospacedDigit()
                    .accessibilityIdentifier("approve.monitor.countdown")
            } header: {
                SettingsHeader("pairing.guestSessionInProgress")
            }
            Section {
                if journal.isEmpty {
                    Text("pairing.nothingOpenedYet")
                        .foregroundStyle(.secondaryInk)
                } else {
                    ForEach(journal) { entry in
                        HStack(spacing: Theme.Space.m) {
                            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                                Text(entry.title.isEmpty ? String(localized: "Élément") : entry.title).lineLimit(1)
                                Text(Self.label(entry.action)).font(.footnote).foregroundStyle(.secondaryInk)
                            }
                            Spacer(minLength: 0)
                            Text(entry.at.formatted(date: .omitted, time: .shortened))
                                .font(.footnote.monospacedDigit())
                                .foregroundStyle(.secondaryInk)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            } header: {
                SettingsHeader("app.log")
            } footer: {
                SettingsFootnote("pairing.logDisappearsWhenSession")
            }
            Section {
                Button("pairing.endSession", role: .destructive) {
                    Task { await flow.endPublicSession() }
                }
                .accessibilityIdentifier("approve.monitor.end")
            }
        }
        .formStyle(.grouped)
    }

    private static func label(_ action: FfiAuditAction) -> String {
        switch action {
        case .opened: String(localized: "Ouvert")
        case .copied(let label): String(localized: "pairing.copied \(label)")
        }
    }
}
#endif
