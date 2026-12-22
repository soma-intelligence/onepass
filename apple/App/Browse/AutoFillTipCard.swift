import DesignKit
import SwiftUI
import VaultKit

/// "Remplis tes mots de passe avec Cléon" (spec 6 and 7): on Accueil (iPhone) and at the bottom of
/// the sidebar (iPad and Mac) while Cléon is not the AutoFill provider. "Activer" shows the system
/// prompt; the close button hides the card for good (`autofillTipDismissed`). The caller shows it
/// only when `AppModel.showsAutoFillTip` is true.
struct AutoFillTipCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var requesting = false
    /// One line for the Mac sidebar: the name, "Activer", close.
    var compact = false

    var body: some View {
        Group {
            if compact { compactBody } else { fullBody }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("autofill.tip")
    }

    private var compactBody: some View {
        HStack(spacing: Theme.Space.s) {
            Text("term.autofill")
                .font(.callout.weight(.medium))
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("app.turnOn") { activate() }
                .cardActionStyle(quiet: true)
                .fixedSize()
                .disabled(requesting)
                .accessibilityIdentifier("autofill.tip.enable")
            closeButton
        }
    }

    private var fullBody: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            HStack(alignment: .top, spacing: Theme.Space.s) {
                Text("browse.fillPasswordsWithOnepass")
                    .font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                closeButton
            }
            Button("app.turnOnOnepass") { activate() }
                .buttonStyle(.glassProminent).tint(Theme.accent)
                .controlSize(Platform.isMac ? .regular : .large)
                .disabled(requesting)
                .accessibilityIdentifier("autofill.tip.enable")
        }
    }

    private var closeButton: some View {
        Button {
            withAnimation(Motion.layout(reduceMotion: reduceMotion)) { model.dismissAutoFillTip() }
        } label: {
            Image(systemName: "xmark")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondaryInk)
                .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("Fermer"))
        .accessibilityIdentifier("autofill.tip.dismiss")
    }

    private func activate() {
        guard !requesting else { return }
        requesting = true
        Task {
            await model.requestAutoFillActivation()
            requesting = false
        }
    }
}
