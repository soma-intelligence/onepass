import Charts
import DesignKit
import SwiftUI
import VaultKit

/// "Crypto" (spec 2026-11-02-crypto-watch, section 6): watch-only balances of the crypto wallet
/// items. The total in the user's currency with its change over the period and a full-width line
/// chart, two actions (Recevoir, Ouvrir dans…; the rest is in the bar's menu), then the
/// cards the user orders: holdings per wallet, Bitcoin and Ether tiles, movers among the holdings,
/// the market. Read only: nothing here signs, sends or swaps; "Ouvrir dans…" opens the user's
/// wallet app. Balances are fetched when the screen opens and on pull to refresh, never otherwise.
struct CryptoPortfolioView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var selection: Date?
    @State private var showReceive = false
    @State private var showSettings = false
    @State private var showCustomize = false
    @State private var collapsed: Set<String> = []
    @State private var moversUp = true
    @State private var marketExpanded = false

    private var watch: CryptoWatch { model.cryptoWatch }

    var body: some View {
        ScrollView {
            VStack(spacing: Theme.Space.l) {
                if !watch.isEnabled {
                    CryptoOffCard { showSettings = true }
                        .padding(.top, Theme.Space.xxl)
                } else if watch.targets.isEmpty {
                    CryptoEmptyCard()
                        .padding(.top, Theme.Space.xxl)
                } else if let portfolio = watch.portfolio() {
                    header(portfolio)
                    actions
                    ForEach(watch.settings.visibleSections, id: \.self) { section in
                        sectionView(section, portfolio)
                    }
                    footer
                } else {
                    ProgressView().padding(.top, Theme.Space.xxxl)
                }
            }
            .padding(.bottom, Theme.Space.xxl)
            .frame(maxWidth: 640)
            // Same side margins as the other pages: on the Mac the rounded pane hides the first points.
            .padding(.horizontal, Platform.isMac ? Theme.Space.l : 0)
            .frame(maxWidth: .infinity)
        }
        .background { CryptoBackdrop() }
        .navigationTitle(Text("crypto.title"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu("crypto.action.more", systemImage: "ellipsis") {
                    if watch.isEnabled, !watch.targets.isEmpty {
                        Button("crypto.action.refresh", systemImage: "arrow.clockwise") {
                            Task { await watch.refresh() }
                        }
                        .disabled(watch.phase == .refreshing)
                        .accessibilityIdentifier("crypto.refresh")
                        Button("crypto.customize", systemImage: "rectangle.3.group") { showCustomize = true }
                            .accessibilityIdentifier("crypto.customize")
                    }
                    Button("crypto.settings.title", systemImage: "gearshape") { showSettings = true }
                        .accessibilityIdentifier("crypto.settings")
                }
                .tint(.primary)
                .accessibilityIdentifier("crypto.more")
            }
        }
        .vaultRefresh { await watch.refresh() }
        .task {
            await model.prepareCryptoWatch()
            await watch.refreshIfStale()
        }
        .onChange(of: watch.settings.period) {
            Task { await watch.refreshIfStale() }
        }
        .sheet(isPresented: $showReceive) {
            CryptoReceiveSheet(addresses: ReceiveAddress.all(watch))
        }
        .sheet(isPresented: $showSettings) {
            NavigationStack { CryptoSettingsView(showsDone: true) }
        }
        .sheet(isPresented: $showCustomize) {
            CryptoCustomizeSheet()
        }
        .environment(watch)
        .accessibilityIdentifier("page.crypto")
    }

    // MARK: Header

    private func header(_ p: CryptoPortfolio) -> some View {
        let point = selection.flatMap { s in p.history.min { abs($0.date.timeIntervalSince(s)) < abs($1.date.timeIntervalSince(s)) } }
        let shown = point.map { Decimal($0.value) } ?? p.total
        let (whole, rest) = CryptoFormat.split(CryptoFormat.money(shown, currency: p.currency))
        return VStack(spacing: Theme.Space.xs) {
            HStack(alignment: .firstTextBaseline, spacing: 0) {
                Text(verbatim: whole).rxFont(.display)
                Text(verbatim: rest).rxFont(.title)
            }
            .monospacedDigit()
            .minimumScaleFactor(0.4)
            .lineLimit(1)
            .padding(.horizontal, Theme.Space.l)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text("crypto.total \(CryptoFormat.money(shown, currency: p.currency))"))
            .accessibilityIdentifier("crypto.total")
            HStack(spacing: Theme.Space.s) {
                if let point, let first = p.history.first {
                    Text(verbatim: point.date.formatted(date: .abbreviated, time: .shortened))
                        .foregroundStyle(.secondaryInk)
                    ChangeLabel(change: first.value > 0 ? (point.value - first.value) / first.value * 100 : nil)
                } else {
                    if let v = p.changeValue {
                        Text(verbatim: (v >= 0 ? "+" : "") + CryptoFormat.money(v, currency: p.currency))
                            .monospacedDigit()
                            .foregroundStyle(.secondaryInk)
                    }
                    ChangeLabel(change: p.changePercent)
                }
            }
            .font(.subheadline)
            .lineLimit(1)
            .minimumScaleFactor(0.6)
            .padding(.horizontal, Theme.Space.l)
            if p.history.count > 1 {
                CryptoLineChart(points: p.history, selection: $selection)
                    .frame(height: 210)
                    // Edge to edge on the iPhone; on the Mac as wide as the cards of the page.
                    .padding(.horizontal, Platform.isMac ? Theme.Space.l : 0)
                    .padding(.top, Theme.Space.l)
            }
            PeriodPicker(period: Binding(
                get: { watch.settings.period },
                set: { p in watch.update { $0.period = p } }))
                .padding(.horizontal, Theme.Space.l)
                .padding(.top, Theme.Space.s)
        }
        .padding(.top, Theme.Space.xl)
    }

    // MARK: Actions

    /// Receiving shows an address; anything that moves money happens in the wallet app, and the line
    /// under the buttons says so.
    private var actions: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: Theme.Space.s)) : AnyLayout(HStackLayout(spacing: Theme.Space.s))
        return VStack(spacing: Theme.Space.s) {
            layout {
                Button { showReceive = true } label: { Self.actionLabel("crypto.action.receive") }
                    .accessibilityIdentifier("crypto.receive")
                WalletHandoffMenu(address: ReceiveAddress.all(watch).first) { Self.actionLabel("crypto.action.openIn") }
                    .accessibilityIdentifier("crypto.openIn")
            }
            .buttonStyle(.plain)
            Text("crypto.readOnly.notice")
                .font(.footnote)
                .foregroundStyle(.secondaryInk)
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, Theme.Space.l)
    }

    /// Solid: inside a Menu's label, glass spreads over the title too.
    static func actionLabel(_ title: LocalizedStringKey) -> some View {
        Text(title)
            .font(.body.weight(.medium))
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.s)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(Theme.RX.Palette.cardBackground.color, in: .capsule)
            .contentShape(.capsule)
    }

    // MARK: Sections

    @ViewBuilder private func sectionView(_ section: CryptoSection, _ p: CryptoPortfolio) -> some View {
        switch section {
        case .holdings:
            ForEach(p.wallets) { wallet in
                walletCard(wallet, currency: p.currency, showsValue: p.wallets.count > 1)
            }
        case .tiles:
            tiles(p)
        case .movers:
            if p.holdings.count > 1 { movers(p) }
        case .market:
            if let market = watch.snapshot?.market, !market.isEmpty { marketCard(market, currency: p.currency) }
        }
    }

    /// `showsValue`: with one wallet, its value is the total above.
    private func walletCard(_ w: CryptoWalletTotal, currency: String, showsValue: Bool) -> some View {
        let open = !collapsed.contains(w.itemID)
        return CryptoCard {
            Button {
                withAnimation(Motion.fold(reduceMotion: reduceMotion)) {
                    if open { collapsed.insert(w.itemID) } else { collapsed.remove(w.itemID) }
                }
            } label: {
                HStack(spacing: Theme.Space.m) {
                    VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                        Text(verbatim: w.title).font(.headline).foregroundStyle(.primary)
                        if showsValue {
                            HStack(spacing: Theme.Space.s) {
                                Text(verbatim: CryptoFormat.money(w.value, currency: currency))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondaryInk)
                                ChangeLabel(change: w.change)
                            }
                            .font(.subheadline)
                        }
                    }
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.down")
                        .font(.footnote.weight(.bold))
                        .foregroundStyle(.secondaryInk)
                        .rotationEffect(.degrees(open ? 0 : -90))
                }
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.m)
                .frame(minHeight: 44)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(.isHeader)
            .accessibilityValue(open ? Text("crypto.expanded") : Text("crypto.collapsed"))
            if open {
                VStack(alignment: .leading, spacing: 0) {
                    if w.holdings.isEmpty {
                        Text("crypto.wallet.empty")
                            .font(.subheadline)
                            .foregroundStyle(.secondaryInk)
                            .padding(.horizontal, Theme.Space.l)
                    } else {
                        ForEach(w.holdings) { h in
                            coinLink(h.coin) { HoldingRow(holding: h, currency: currency) }
                        }
                    }
                }
                .padding(.bottom, Theme.Space.s)
            }
        }
        .padding(.horizontal, Theme.Space.l)
    }

    @ViewBuilder private func coinLink<L: View>(_ coin: String, @ViewBuilder label: () -> L) -> some View {
        #if os(iOS)
        NavigationLink(value: PhoneRoute.cryptoCoin(coin)) { label() }
            .buttonStyle(.plain)
            .accessibilityIdentifier("crypto.coin.\(coin)")
        #else
        NavigationLink(value: CryptoCoinRoute(coin: coin)) { label() }
            .buttonStyle(.plain)
        #endif
    }

    private func tiles(_ p: CryptoPortfolio) -> some View {
        let held = p.holdings.filter { watch.snapshot?.charts[$0.coin]?[watch.settings.period] != nil }.map(\.coin)
        let coins = Array((held + ["bitcoin", "ethereum"]).reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }.prefix(2))
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: Theme.Space.m)) : AnyLayout(HStackLayout(spacing: Theme.Space.m))
        return layout {
            ForEach(coins, id: \.self) { coin in
                coinLink(coin) { PriceTile(coin: coin, currency: p.currency) }
            }
        }
        .padding(.horizontal, Theme.Space.l)
    }

    private func movers(_ p: CryptoPortfolio) -> some View {
        let ranked = p.holdings.filter { $0.change != nil }
            .sorted { moversUp ? $0.change! > $1.change! : $0.change! < $1.change! }
            .filter { moversUp ? $0.change! >= 0 : $0.change! < 0 }
            .prefix(4)
        return CryptoCard {
            CryptoCardTitle(title: "crypto.movers")
            Picker(selection: $moversUp) {
                Text("crypto.movers.up").tag(true)
                Text("crypto.movers.down").tag(false)
            } label: {
                Text("crypto.movers")
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.s)
            if ranked.isEmpty {
                Text(moversUp ? "crypto.movers.noneUp" : "crypto.movers.noneDown")
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
                    .padding(.horizontal, Theme.Space.l)
                    .padding(.bottom, Theme.Space.l)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(ranked)) { h in
                        coinLink(h.coin) {
                            HStack(spacing: Theme.Space.m) {
                                CoinIcon(coin: h.coin, symbol: h.symbol, size: 32)
                                Text(verbatim: h.name).font(.body).frame(maxWidth: .infinity, alignment: .leading)
                                ChangeLabel(change: h.change)
                            }
                            .padding(.horizontal, Theme.Space.l)
                            .padding(.vertical, Theme.Space.s)
                            .frame(minHeight: 44)
                            .contentShape(.rect)
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
                .padding(.bottom, Theme.Space.s)
            }
        }
        .padding(.horizontal, Theme.Space.l)
    }

    private func marketCard(_ market: [CryptoMarketCoin], currency: String) -> some View {
        let shown = marketExpanded ? market : Array(market.prefix(5))
        return CryptoCard {
            CryptoCardTitle(title: "crypto.market")
            ForEach(shown) { c in
                CryptoAmountRow(coin: c.id, symbol: c.symbol, name: c.name) {
                    Text(verbatim: CryptoFormat.money(c.price, currency: currency))
                        .font(.body)
                        .monospacedDigit()
                    ChangeLabel(change: c.change24h)
                }
            }
            if market.count > 5 {
                Button {
                    withAnimation(Motion.layout(reduceMotion: reduceMotion)) { marketExpanded.toggle() }
                } label: {
                    Text(marketExpanded ? "crypto.market.less" : "crypto.market.all")
                        .font(.body.weight(.medium))
                        .foregroundStyle(.accentInk)
                        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        .padding(.horizontal, Theme.Space.l)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
            }
            Text("crypto.market.note")
                .font(.footnote)
                .foregroundStyle(.secondaryInk)
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.m)
        }
        .padding(.horizontal, Theme.Space.l)
    }

    private var footer: some View {
        VStack(spacing: Theme.Space.s) {
            if let snap = watch.snapshot {
                if watch.phase == .offline {
                    Label {
                        Text("crypto.asOf.offline \(snap.fetchedAt.formatted(date: .abbreviated, time: .shortened))")
                    } icon: {
                        Image(systemName: "wifi.slash")
                    }
                } else {
                    HStack(spacing: Theme.Space.s) {
                        Text("crypto.asOf \(snap.fetchedAt.formatted(date: .omitted, time: .shortened))")
                        if watch.phase == .refreshing {
                            ProgressView().controlSize(.small).accessibilityLabel(Text("crypto.refreshing"))
                        }
                    }
                }
                if snap.wallets.contains(where: { !$0.failed.isEmpty }), watch.phase != .offline {
                    Text("crypto.partial")
                }
            }
            Text("crypto.privacy.notice")
        }
        .font(.footnote)
        .foregroundStyle(.secondaryInk)
        .multilineTextAlignment(.center)
        .padding(.horizontal, Theme.Space.xl)
        .padding(.top, Theme.Space.xs)
    }
}

/// The neutral page under the Crypto screens.
struct CryptoBackdrop: View {
    var body: some View {
        Theme.RX.Palette.pageBackground.color.ignoresSafeArea()
    }
}

/// A coin's price tile: ticker, mark, price, change, sparkline over the period with a dotted line at
/// the open.
struct PriceTile: View {
    @Environment(CryptoWatch.self) private var watch
    let coin: String
    let currency: String

    var body: some View {
        let asset = CryptoCatalog.coin(coin)
        let price = watch.snapshot?.prices[coin]
        let points = watch.snapshot?.charts[coin]?[watch.settings.period] ?? []
        let change: Double? = {
            if let f = points.first?.value, let l = points.last?.value, f > 0 { return (l - f) / f * 100 }
            return watch.settings.period == .day ? price?.change24h : nil
        }()
        VStack(alignment: .leading, spacing: Theme.Space.xs) {
            HStack {
                Text(verbatim: asset?.symbol ?? coin)
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
                Spacer()
                CoinIcon(coin: coin, symbol: asset?.symbol ?? "", size: 26)
            }
            if let price {
                Text(verbatim: CryptoFormat.money(price.price, currency: currency))
                    .font(.headline)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
            }
            ChangeLabel(change: change, font: .footnote)
            if points.count > 1 {
                CryptoLineChart(points: points, lineWidth: 1.6, baseline: true)
                    .frame(height: 70)
                    .padding(.top, Theme.Space.s)
            }
        }
        .padding(Theme.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.RX.Palette.cardBackground.color, in: .rect(cornerRadius: Theme.RX.Radius.card, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

/// The watch is off: what it does, what leaves the device, and the switch.
struct CryptoOffCard: View {
    let turnOn: () -> Void

    var body: some View {
        VStack(spacing: Theme.Space.m) {
            Text("crypto.off.title").font(.title2.weight(.bold)).multilineTextAlignment(.center)
            Text("crypto.off.body")
                .font(.callout)
                .foregroundStyle(.secondaryInk)
                .multilineTextAlignment(.center)
            Button(action: turnOn) {
                Text("crypto.off.action").font(.headline).padding(.horizontal, Theme.Space.s).frame(minHeight: 34)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .accessibilityIdentifier("crypto.turnOn")
        }
        .padding(.horizontal, Theme.Space.xxl)
    }
}

/// On, but no wallet has a public address or an xpub yet.
struct CryptoEmptyCard: View {
    #if os(macOS)
    @Environment(AppModel.self) private var model
    #endif

    var body: some View {
        VStack(spacing: Theme.Space.m) {
            Text("crypto.empty.title").font(.title2.weight(.bold)).multilineTextAlignment(.center)
            Text("crypto.empty.body")
                .font(.callout)
                .foregroundStyle(.secondaryInk)
                .multilineTextAlignment(.center)
            #if os(iOS)
            NavigationLink(value: PhoneRoute.list(.category(.cryptoWallet))) {
                Text("crypto.empty.action").font(.headline).padding(.horizontal, Theme.Space.s).frame(minHeight: 34)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            #elseif os(macOS)
            Button("crypto.empty.action") { model.showItems(.category(.cryptoWallet)) }
                .buttonStyle(.glassProminent).controlSize(.large).tint(Theme.accent)
            #endif
        }
        .padding(.horizontal, Theme.Space.xxl)
    }
}

/// "Personnaliser": order and show the cards.
struct CryptoCustomizeSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(CryptoWatch.self) private var watch

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(watch.settings.sections, id: \.self) { s in
                        Toggle(isOn: Binding(
                            get: { !watch.settings.hiddenSections.contains(s) },
                            set: { on in watch.update { if on { $0.hiddenSections.remove(s) } else { $0.hiddenSections.insert(s) } } }
                        )) {
                            Text(Self.title(s))
                        }
                    }
                    .onMove { from, to in watch.update { $0.sections.move(fromOffsets: from, toOffset: to) } }
                }
            }
            #if os(iOS)
            .environment(\.editMode, .constant(.active))
            #endif
            .navigationTitle(Text("crypto.customize"))
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.done") { dismiss() }
                }
            }
        }
    }

    static func title(_ s: CryptoSection) -> LocalizedStringKey {
        switch s {
        case .holdings: "crypto.section.holdings"
        case .tiles: "crypto.section.tiles"
        case .movers: "crypto.movers"
        case .market: "crypto.market"
        }
    }
}

/// A coin of the Crypto screen on the Mac (the phone uses `PhoneRoute.cryptoCoin`).
struct CryptoCoinRoute: Hashable {
    let coin: String
}

/// The Crypto page of the sidebar (Mac, iPad in regular width), inside the page column's stack.
struct CryptoSplitPage: View {
    var body: some View {
        CryptoPortfolioView()
            #if os(iOS)
            .navigationDestination(for: PhoneRoute.self) { route in
                switch route {
                case .cryptoCoin(let coin): CryptoCoinView(coin: coin)
                case .crypto: CryptoPortfolioView()
                case .item(let ref): ItemDetailView(ref: ref).id(ref)
                case .list(let filter): CategoryListView(filter: filter)
                case .watchtower(let title, let itemIDs, let check):
                    WatchtowerItemsList(title: title, itemIDs: itemIDs, check: check)
                case .duplicates: DuplicatesReviewView()
                case .profile: ProfileView()
                case .watchtowerPage: WatchtowerTab().environment(\.watchtowerPushed, true)
                case .emergency: EmergencySheetView()
                case .recents: RXRecentsPage()
                }
            }
            #else
            .navigationDestination(for: CryptoCoinRoute.self) { route in
                CryptoCoinView(coin: route.coin)
            }
            #endif
    }
}
