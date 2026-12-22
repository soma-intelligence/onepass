import Charts
import DesignKit
import SwiftUI
import VaultKit

/// One coin: value held and its chart over the period, the amount per wallet and address, each
/// address with Copier and its QR code, and "Ouvrir dans…" (hand-off to the wallet app).
struct CryptoCoinView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    let coin: String
    @State private var selection: Date?
    @State private var receive: ReceiveAddress?

    private var watch: CryptoWatch { model.cryptoWatch }

    var body: some View {
        let portfolio = watch.portfolio()
        let holding = portfolio?.holdings.first { $0.coin == coin }
        let asset = CryptoCatalog.coin(coin)
        let currency = portfolio?.currency ?? watch.settings.currency
        let price = watch.snapshot?.prices[coin]
        let points = watch.snapshot?.charts[coin]?[watch.settings.period] ?? []
        ScrollView {
            VStack(spacing: Theme.Space.l) {
                VStack(spacing: Theme.Space.xs) {
                    CoinIcon(coin: coin, symbol: asset?.symbol ?? "", size: 56)
                    if let holding {
                        Text(verbatim: holding.value.map { CryptoFormat.money($0, currency: currency) }
                             ?? CryptoFormat.amount(holding.amount, symbol: holding.symbol))
                            .rxFont(.displaySmall)
                            .monospacedDigit()
                            .minimumScaleFactor(0.4)
                            .lineLimit(1)
                            .accessibilityIdentifier("crypto.coin.value")
                        if holding.value != nil {
                            Text(verbatim: CryptoFormat.amount(holding.amount, symbol: holding.symbol))
                                .font(.subheadline)
                                .monospacedDigit()
                                .foregroundStyle(.secondaryInk)
                        }
                    }
                    if let price {
                        HStack(spacing: Theme.Space.s) {
                            Text("crypto.coin.price \(CryptoFormat.money(price.price, currency: currency))")
                                .foregroundStyle(.secondaryInk)
                            ChangeLabel(change: change(points: points, price: price))
                        }
                        .font(.subheadline)
                    }
                }
                .padding(.top, Theme.Space.lx)
                .padding(.horizontal, Theme.Space.l)
                if points.count > 1 {
                    let selected = selection.flatMap { s in points.min { abs($0.date.timeIntervalSince(s)) < abs($1.date.timeIntervalSince(s)) } }
                    // One line kept for the point under the finger, so the chart never moves.
                    Text(verbatim: selected.map {
                        "\(CryptoFormat.money(Decimal($0.value), currency: currency)), \($0.date.formatted(date: .abbreviated, time: .shortened))"
                    } ?? " ")
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.secondaryInk)
                    CryptoLineChart(points: points, baseline: true, selection: $selection)
                        .frame(height: 200)
                }
                PeriodPicker(period: Binding(get: { watch.settings.period }, set: { p in watch.update { $0.period = p } }))
                    .padding(.horizontal, Theme.Space.l)
                if let holding {
                    CryptoCard {
                        CryptoCardTitle(title: "crypto.coin.byWallet")
                        VStack(spacing: 0) {
                            ForEach(Array(holding.parts.enumerated()), id: \.offset) { _, part in
                                partRow(part, symbol: holding.symbol, price: holding.price, currency: currency)
                            }
                        }
                        .padding(.bottom, Theme.Space.s)
                    }
                    .padding(.horizontal, Theme.Space.l)
                }
                if let chain = asset?.chain {
                    WalletHandoffMenu(address: ReceiveAddress.all(watch, chain: chain).first) {
                        CryptoPortfolioView.actionLabel("crypto.action.openIn")
                    }
                    .buttonStyle(.plain)
                    .padding(.horizontal, Theme.Space.l)
                    .accessibilityIdentifier("crypto.coin.openIn")
                }
                Text("crypto.readOnly.notice")
                    .font(.footnote)
                    .foregroundStyle(.secondaryInk)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, Theme.Space.xl)
            }
            .padding(.bottom, Theme.Space.xxl)
            .frame(maxWidth: 640)
            // Same side margins as the other pages: on the Mac the rounded pane hides the first points.
            .padding(.horizontal, Platform.isMac ? Theme.Space.l : 0)
            .frame(maxWidth: .infinity)
        }
        .background { CryptoBackdrop() }
        .navigationTitle(Text(verbatim: holding?.name ?? asset?.name ?? coin))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .vaultRefresh { await watch.refresh() }
        .onChange(of: watch.settings.period) { Task { await watch.refreshIfStale() } }
        .sheet(item: $receive) { a in
            CryptoReceiveSheet(addresses: [a])
        }
        .environment(watch)
    }

    private func change(points: [CryptoChartPoint], price: CryptoPrice) -> Double? {
        if let f = points.first?.value, let l = points.last?.value, f > 0 { return (l - f) / f * 100 }
        return watch.settings.period == .day ? price.change24h : nil
    }

    /// The network and the address stay readable: a wrong network loses the coins.
    private func partRow(_ part: CryptoHolding.Part, symbol: String, price: Decimal?, currency: String) -> some View {
        let stacked = typeSize.isAccessibilitySize
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xs))
            : AnyLayout(HStackLayout(spacing: Theme.Space.m))
        return HStack(spacing: Theme.Space.s) {
            layout {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(verbatim: part.wallet).font(.body)
                    Group {
                        if part.fromXpub {
                            Text("crypto.coin.xpub \(CryptoFormat.short(part.address))")
                        } else {
                            Text(verbatim: part.chain.name)
                            Text(verbatim: CryptoFormat.short(part.address)).monospaced()
                        }
                    }
                    .font(.footnote)
                    .foregroundStyle(.secondaryInk)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: stacked ? .leading : .trailing, spacing: Theme.Space.xxs) {
                    Text(verbatim: CryptoFormat.amount(part.amount, symbol: symbol)).font(.body).monospacedDigit()
                    if let price {
                        Text(verbatim: CryptoFormat.money(part.amount * price, currency: currency))
                            .font(.footnote).foregroundStyle(.secondaryInk).monospacedDigit()
                    }
                }
            }
            Menu {
                if !part.fromXpub {
                    Button("common.copy", systemImage: "doc.on.doc") {
                        model.session.copy(part.address, concealed: false)
                        model.showToast(String(localized: "crypto.copied"))
                    }
                    Button("crypto.coin.showQR", systemImage: "qrcode") {
                        receive = ReceiveAddress(chain: part.chain, address: part.address, wallet: part.wallet)
                    }
                } else if let next = watch.snapshot?.wallets.first(where: { $0.itemID == part.itemID })?.nextReceive {
                    Button("crypto.coin.nextReceive", systemImage: "qrcode") {
                        receive = ReceiveAddress(chain: .bitcoin, address: next, wallet: part.wallet)
                    }
                }
                #if os(iOS)
                PhoneItemLink(ref: ItemRef(vaultID: part.vaultID, itemID: part.itemID)) {
                    Label("crypto.coin.openItem", systemImage: "wallet.bifold")
                }
                #endif
            } label: {
                Image(systemName: "ellipsis")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.secondaryInk)
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
            }
            .accessibilityLabel(Text("crypto.coin.actions"))
        }
        .padding(.leading, Theme.Space.l)
        .padding(.trailing, Theme.Space.xs)
        .padding(.vertical, Theme.Space.s)
    }
}
