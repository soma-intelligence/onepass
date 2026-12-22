#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// Watchtower (spec 2026-11-02-crypto-watch, section 7): wallets with a non-zero watched balance
/// whose recovery phrase is stored without per-item Travel Mode protection. "Voir les éléments"
/// lists them; each item's detail carries the Travel Mode switches ("Masquer en Travel Mode",
/// "Protection renforcée") where the per-item travel feature is present. The card reads the
/// cached balances only: Watchtower never triggers a balance request, and prepares the watch
/// itself (a card that is not shown never runs a task).
struct CryptoPhraseAlertCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let wallets = model.cryptoWatch.unprotectedFundedWallets
        if !wallets.isEmpty {
            NavigationLink(value: PhoneRoute.watchtower(
                title: String(localized: "crypto.watchtower.title"), itemIDs: Set(wallets.map(\.itemId)), check: nil)) {
                RXAlertCard(
                    title: Text("crypto.watchtower.title"), message: Text("crypto.watchtower.body"),
                    systemImage: "exclamationmark.shield.fill", tone: .alert, chevron: false,
                    action: Text("crypto.watchtower.action"))
                    .contentShape(.rect(cornerRadius: Theme.RX.Radius.card))
            }
            .buttonStyle(PressableButtonStyle())
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("watchtower.show.cryptoPhrase")
        }
    }
}
#endif
