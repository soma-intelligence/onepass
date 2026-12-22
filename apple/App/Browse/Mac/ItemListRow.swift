import DesignKit
import SwiftUI
import VaultKit

/// One row of an item list (Mac and iPad list column, iPhone lists): icon (site icon when loaded,
/// otherwise the category tile), title, a second line when it says something more, and a star on the
/// icon's corner for favorites. Platform neutral: the host list handles selection or navigation.
struct ItemListRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    private let summary: FfiItemSummary
    private let vaultName: String?
    /// The automatic icon the task found (never the chosen one, read from memory at each frame).
    @State private var resolved: ResolvedIcon?

    init(summary: FfiItemSummary, vaultName: String?) {
        self.summary = summary
        self.vaultName = vaultName
    }

    private var secondLine: String? { summary.secondLine }

    /// Type, title, second line, each once (the icon's own label names the title again), then what
    /// the row only draws: the star, Travel Mode, and the vault when the list mixes several.
    private var spoken: Text {
        var parts = [ItemCategory.of(summary.itemType).singular, summary.title]
        if let secondLine { parts.append(secondLine) }
        if summary.favorite { parts.append(String(localized: "Favori")) }
        if summary.travelHidden { parts.append(String(localized: "item.travel.hidden")) }
        if summary.travelGuard { parts.append(String(localized: "item.travel.guard")) }
        if let vaultName { parts.append(vaultName) }
        return Text(verbatim: parts.joined(separator: ", "))
    }

    private var taskID: ItemIconTaskID { ItemIconTaskID(summary, epoch: model.iconEpoch) }

    /// The row draws the icon the person chose (loaded from the vault): the row's accessibility
    /// value says so, and the icon carries `list.row.icon.custom` (UI tests).
    private var showsCustomIcon: Bool { model.iconLoader.chosenIcon(CustomIconKey(summary)) != nil }

    /// The site icon tile: 36 pt on iPhone and iPad, 40 pt on the Mac.
    #if os(iOS)
    static let iconSize: CGFloat = 36
    #else
    static let iconSize: CGFloat = 40
    #endif
    /// Gap between the icon and the title.
    static let iconSpacing: CGFloat = 12

    var body: some View {
        HStack(spacing: Self.iconSpacing) {
            ItemIcon(type: summary.itemType, title: summary.title, siteIcon: model.iconLoader.shownIcon(taskID, resolved: resolved), size: Self.iconSize, brand: summary.cardBrand,
                useCategory: summary.usesCategoryIcon, tint: ItemTint.color(named: summary.color),
                domain: ItemIconResolver.registrableDomain(summary.primaryUrl))
                .accessibilityIdentifier(showsCustomIcon ? "list.row.icon.custom" : "")
                .favoriteBadge(summary.favorite, iconSize: Self.iconSize)
            VStack(alignment: .leading, spacing: 1) {
                Text(summary.title)
                    .font(.body.weight(.semibold))
                    .lineLimit(typeSize.isAccessibilitySize ? 3 : 1)
                if let secondLine {
                    Text(secondLine)
                        .font(.subheadline)
                        .foregroundStyle(.secondaryInk)
                        .lineLimit(typeSize.isAccessibilitySize ? 3 : 1)
                }
            }
            Spacer(minLength: 4)
            // Travel Mode per item (spec 2026-11-02): what leaves or locks harder while travelling.
            if summary.travelHidden || summary.travelGuard {
                Image(systemName: summary.travelHidden ? "airplane" : "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondaryInk)
                    .help(summary.travelHidden ? "item.travel.hidden" : "item.travel.guard")
            }
        }
        .padding(.vertical, 3)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
        .accessibilityAddTraits(.isButton)
        .accessibilityValue(showsCustomIcon ? Text("list.row.customIcon") : Text(verbatim: ""))
        .accessibilityIdentifier("list.row.\(summary.title)")
        .task(id: taskID) {
            let id = taskID
            resolved = ResolvedIcon(id: id, data: await model.iconLoader.icon(for: id.url, title: id.title, custom: id.custom))
        }
    }
}

extension FfiItemSummary {
    /// The line under the title in a list: what tells the item from another one, or "Se connecte avec
    /// GitHub" for a login with no username. Nil when only the type is left to say: the icon says it.
    var secondLine: String? {
        if subtitle.isEmpty, let signInProvider {
            return String(localized: "browse.signsInWith \(LoginProvider.displayName(signInProvider))")
        }
        return listSubtitle.isEmpty ? nil : listSubtitle
    }
}

/// "Icône de la catégorie" draws the category artwork, unless the person chose an icon: a chosen
/// icon comes first (spec 2026-11-14 part D). "Réinitialiser l'icône" brings the category back.
extension FfiItemSummary {
    var usesCategoryIcon: Bool { iconCategory && CustomIconKey(self) == nil }
}

extension FfiItem {
    var usesCategoryIcon: Bool { iconCategory && CustomIconKey(self) == nil }
}

/// What an icon task follows: the item's address, its title (the pack's brand names), its chosen
/// icon (a new one is a new key) and `AppModel.iconEpoch` (the app back in front or unlocked: a
/// chosen icon purged meanwhile loads again).
struct ItemIconTaskID: Equatable {
    let url: String?
    let title: String
    let custom: CustomIconKey?
    let epoch: Int

    /// Same item icon, whatever the epoch: an automatic icon found before a purge still stands.
    func sameIcon(as other: ItemIconTaskID) -> Bool {
        url == other.url && title == other.title && custom == other.custom
    }
}

extension ItemIconTaskID {
    init(_ summary: FfiItemSummary, epoch: Int) {
        self.init(url: summary.primaryUrl, title: summary.title, custom: CustomIconKey(summary), epoch: epoch)
    }
}

/// The automatic icon an icon task found, with what it was found for. Never the chosen icon: that
/// one is read from `CustomIconStore` at each frame, so a lock or sign out (`removeAll`) leaves no
/// copy in view state.
struct ResolvedIcon: Equatable {
    let id: ItemIconTaskID
    let data: Data?
    /// Distinct per answer, so a chosen icon that just loaded redraws the view even when the
    /// automatic icon is unchanged.
    let answer = UUID()
}

extension ItemIconResolver {
    /// What an item's icon view draws: the chosen icon in memory now, else the automatic icon its
    /// task found for `id` (one found for an older address or title is ignored; one from an older
    /// epoch stands, so a return to the app never blinks), else the automatic icon already on this
    /// device.
    func shownIcon(_ id: ItemIconTaskID, resolved: ResolvedIcon?) -> Data? {
        if let chosen = chosenIcon(id.custom) { return chosen }
        if let resolved, resolved.id.sameIcon(as: id) { return resolved.data }
        return cachedIcon(for: id.url, title: id.title, custom: nil)
    }
}

/// Hands `content` the item's icon already on this device (`ItemIconResolver.cachedIcon`, the
/// chosen icon first), loads the chosen icon from the vault in its task, then hands it again. For
/// rows that draw a cached icon only; one that does not load leaves the automatic icon.
struct ItemIconSource<Content: View>: View {
    @Environment(AppModel.self) private var model
    let url: String?
    let title: String
    let custom: CustomIconKey?
    @ViewBuilder var content: (Data?) -> Content
    /// Bumped when a load settles: the icon is read again.
    @State private var loads = 0

    /// The chosen icon, and `AppModel.iconEpoch`: loaded again after a purge.
    private struct SourceTaskID: Equatable {
        let custom: CustomIconKey?
        let epoch: Int
    }

    var body: some View {
        let _ = loads
        content(model.iconLoader.cachedIcon(for: url, title: title, custom: custom))
            .task(id: SourceTaskID(custom: custom, epoch: model.iconEpoch)) {
                guard let custom, let store = model.iconLoader.custom else { return }
                // Also when in memory: asking keeps it among the recently used.
                let missing = store.cached(custom) == nil
                await store.prefetch(custom)
                if missing { loads &+= 1 }
            }
    }
}

extension ItemIconSource {
    /// The icon of a list row. `chosen` false: the automatic icon only (a row of another account).
    init(_ summary: FfiItemSummary, chosen: Bool = true, @ViewBuilder content: @escaping (Data?) -> Content) {
        self.init(
            url: summary.primaryUrl, title: summary.title, custom: chosen ? CustomIconKey(summary) : nil,
            content: content)
    }
}

extension View {
    /// A favorite's star on the bottom-right corner of an item icon: an amber star cut into the
    /// icon (a transparent outline around it, so it reads on any row background, selected or not).
    func favoriteBadge(_ isFavorite: Bool, iconSize: CGFloat) -> some View {
        modifier(FavoriteBadge(isOn: isFavorite, iconSize: iconSize))
    }
}

private struct FavoriteBadge: ViewModifier {
    let isOn: Bool
    /// The icon's size at the default text size: `ItemIcon` grows with Dynamic Type, the star with it.
    let baseSize: CGFloat
    @ScaledMetric(relativeTo: .body) private var scale: CGFloat = 1

    init(isOn: Bool, iconSize: CGFloat) {
        self.isOn = isOn
        baseSize = iconSize
    }

    private var iconSize: CGFloat { baseSize * min(scale, 1.6) }

    static let amber = Color(red: 0xF5 / 255, green: 0xA6 / 255, blue: 0x23 / 255)

    private var star: CGFloat { iconSize * 0.32 }
    /// The gap cut around the star, so it reads on any row background, selected or not.
    private var ring: CGFloat { max(1.25, iconSize * 0.04) }
    /// The star's center, mostly over the icon, its tips just past the corner.
    private var center: CGFloat { iconSize * 0.87 }

    func body(content: Content) -> some View {
        if isOn {
            content
                .mask {
                    ZStack(alignment: .topLeading) {
                        Rectangle()
                        placed(StarShape().fill(.black).overlay {
                            StarShape().stroke(.black, style: StrokeStyle(lineWidth: ring * 2, lineJoin: .round))
                        })
                        .blendMode(.destinationOut)
                    }
                    .compositingGroup()
                }
                .overlay(alignment: .topLeading) {
                    // A thin stroke of the same amber rounds the tips.
                    placed(StarShape().fill(Self.amber).overlay {
                        StarShape().stroke(Self.amber, style: StrokeStyle(lineWidth: star * 0.08, lineJoin: .round))
                    })
                    .accessibilityLabel(Text("Favori"))
                }
        } else {
            content
        }
    }

    private func placed(_ view: some View) -> some View {
        view.frame(width: star, height: star).position(x: center, y: center)
    }
}

/// A five-pointed star drawn as a path: its cut-out ring and its fill share the same geometry.
private struct StarShape: Shape {
    func path(in rect: CGRect) -> Path {
        let center = CGPoint(x: rect.midX, y: rect.midY + rect.height * 0.04)
        let outer = min(rect.width, rect.height) / 2
        let inner = outer * 0.48
        var path = Path()
        for i in 0..<10 {
            let radius = i.isMultiple(of: 2) ? outer : inner
            let angle = -Double.pi / 2 + Double(i) * .pi / 5
            let point = CGPoint(x: center.x + radius * cos(angle), y: center.y + radius * sin(angle))
            if i == 0 { path.move(to: point) } else { path.addLine(to: point) }
        }
        path.closeSubpath()
        return path
    }
}
