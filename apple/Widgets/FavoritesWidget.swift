import GlanceKit
import SwiftUI
import WidgetKit

/// "Favoris": each row opens the item in the app (which asks for the unlock first) (spec 7).
struct FavoritesWidget: Widget {
    static let kind = "me.somalabs.onepass.widget.favorites"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: GlanceProvider()) { entry in
            FavoritesWidgetView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("term.favorites")
        .description("favoritesWidget.opensOneOfFavorites")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

struct FavoritesWidgetView: View {
    let entry: GlanceEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        switch entry.state {
        case .locked:
            GlanceMessage.locked
        case .stale:
            GlanceMessage.stale
        case .available(let snapshot) where snapshot.favorites.isEmpty:
            GlanceMessage("favoritesWidget.addFavoriteInOnepass")
        case .available(let snapshot):
            list(snapshot.favorites)
        }
    }

    @ViewBuilder private func list(_ favorites: [GlanceItem]) -> some View {
        if family == .systemMedium {
            let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]
            LazyVGrid(columns: columns, alignment: .leading, spacing: 0) {
                ForEach(Array(favorites.prefix(6))) { item in
                    Link(destination: item.link.url) {
                        FavoriteRow(item: item)
                            .frame(minHeight: 40)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        } else if let first = favorites.first {
            // A small widget is one tap target: the first favorite only.
            VStack(alignment: .leading, spacing: 8) {
                GlanceSymbol(item: first)
                    .font(.title3)
                Spacer(minLength: 0)
                Text(first.title)
                    .font(.headline)
                    .lineLimit(2)
                    .privacySensitive()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .widgetURL(first.link.url)
        }
    }
}
