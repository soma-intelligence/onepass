import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Top of the detail, straight on the page: the icon, the title, then the vault badge and the
/// favorite's star. The icon and the fields show the category, VoiceOver reads it on the icon.
struct ItemHeader: View {
    @Environment(AppModel.self) private var model
    let item: FfiItem
    /// The RX header (iPhone): a centred 76 pt tile, the large title, the vault chip.
    var centered = false
    var compactLogin = false
    /// Tells the detail which icon data the header draws, for its share preview.
    var onIcon: (Data?) -> Void = { _ in }
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// The automatic icon the task found (the chosen one is read from memory at each frame).
    @State private var resolved: ResolvedIcon?

    /// The site icon tile: 56 pt on iPhone and iPad, 64 pt on the Mac.
    #if os(iOS)
    private static let iconSize: CGFloat = 56
    #else
    private static let iconSize: CGFloat = 64
    #endif

    private var taskID: ItemIconTaskID {
        ItemIconTaskID(url: primaryURL, title: item.title, custom: CustomIconKey(item), epoch: model.iconEpoch)
    }

    private var iconData: Data? { model.iconLoader.shownIcon(taskID, resolved: resolved) }

    private var vault: FfiVault? { model.session.allVaults.first { $0.id == item.vaultId } }

    /// The category. Not the list's subtitle (a username, the end of a card number): the first
    /// field right below says it.
    private var category: String { ItemCategory.of(item.itemType).singular }

    private var primaryURL: String? {
        (item.urls.first(where: \.primary) ?? item.urls.first)?.url
    }

    /// The favorite's star, in the ink of the line it sits on: only the site icon keeps colors.
    /// Not on the icon's corner, where it covered the artwork at the large text sizes.
    @ViewBuilder private var favoriteMark: some View {
        if item.favorite {
            Image(systemName: "star.fill")
                .imageScale(.small)
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                .accessibilityLabel(Text("Favori"))
        }
    }

    @ViewBuilder private var vaultBadge: some View {
        if let vault {
            HStack(spacing: Theme.Space.xs) {
                Image(systemName: VaultStyle.symbol(vault.meta.icon))
                    .symbolRenderingMode(.monochrome)
                    .imageScale(.small)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                Text(vault.meta.name).dbText(maxLines: 2)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityAddTraits(.isStaticText)
            .accessibilityLabel(Text("item.vault \(vault.meta.name)"))
        }
    }

    private var badges: some View {
        HStack(spacing: Theme.Space.s) {
            vaultBadge
            favoriteMark
        }
    }

    private func icon(size: CGFloat) -> some View {
        ItemIcon(type: item.itemType, title: item.title, siteIcon: iconData, size: size, brand: item.cardBrandName,
            useCategory: item.usesCategoryIcon, tint: ItemTint.color(named: item.color),
            domain: ItemIconResolver.registrableDomain(primaryURL))
            .accessibilityElement(children: .ignore)
            .accessibilityAddTraits(.isImage)
            .accessibilityLabel(Text(verbatim: category))
    }

    private func title(centered: Bool) -> some View {
        Text(item.title)
            .multilineTextAlignment(centered ? .center : .leading)
            .lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 3)
            .accessibilityAddTraits(.isHeader)
            .accessibilityIdentifier("item.title")
    }

    var body: some View {
        Group {
            if centered {
                rxBody
            } else {
                classicBody
            }
        }
        .onChange(of: iconData, initial: true) { _, data in onIcon(data) }
        .task(id: taskID) {
            let id = taskID
            resolved = ResolvedIcon(id: id, data: await model.iconLoader.icon(for: id.url, title: id.title, custom: id.custom))
        }
    }

    private var rxBody: some View {
        VStack(spacing: Theme.RX.Space.s) {
            icon(size: 76)
                .padding(.bottom, Theme.RX.Space.xs)
            title(centered: true)
                .rxFont(.largeTitle)
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            badges
                .rxFont(.callout)
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, Theme.RX.Space.xs)
    }

    private var classicBody: some View {
        #if os(macOS)
        let iconSize: CGFloat = compactLogin ? 48 : Self.iconSize
        #else
        let iconSize = Self.iconSize
        #endif
        // Accessibility text sizes: the icon over the title, which takes the whole width.
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.m))
            : AnyLayout(HStackLayout(alignment: .center, spacing: Theme.Space.l))
        return layout {
            icon(size: iconSize)
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                #if os(macOS)
                // The vault already leads the toolbar (its menu moves the item): named once.
                HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
                    title(centered: false)
                        .font(.title.bold())
                    favoriteMark
                        .font(.title3)
                }
                #else
                title(centered: false)
                    .font(.title.bold())
                badges
                    .font(.subheadline)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                #endif
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
