import DesignKit
import SwiftUI
import VaultKit

/// The icon's chevron: site icon or category artwork, and a badge color (the account colors, or
/// none) drawn as the category tile's background. A site icon is never tinted. "Choisir une
/// icône…" opens the icon library (`IconLibrarySheet`); "Réinitialiser l'icône" shows while the item
/// has a chosen icon.
struct IconMenu<Label: View>: View {
    @Binding var item: FfiItem
    var hasCustomIcon = false
    var onChoose: () -> Void = {}
    var onReset: () -> Void = {}
    @ViewBuilder let label: Label

    var body: some View {
        Menu {
            Section {
                Button("editor.icon.choose", action: onChoose)
                    .accessibilityIdentifier("editor.icon.choose")
                if hasCustomIcon {
                    Button("editor.icon.reset", action: onReset)
                        .accessibilityIdentifier("editor.icon.reset")
                }
            }
            Picker("editor.icon", selection: $item.iconCategory) {
                Text("editor.icon.site").tag(false)
                Text("editor.icon.category").tag(true)
            }
            .pickerStyle(.inline)
            .accessibilityIdentifier("editor.icon.category")
            Picker("editor.icon.color", selection: $item.color) {
                Text("editor.icon.noColor").tag(String?.none)
                ForEach(ItemTint.names, id: \.self) { name in
                    Text(LocalizedStringKey("accounts.color." + name)).tag(String?.some(name))
                }
            }
            .pickerStyle(.menu)
        } label: {
            HStack(spacing: Theme.Space.s) {
                label
                Image(systemName: "chevron.down")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            }
            .contentShape(.rect)
            // One control: the picture and its chevron each became a menu button on the Mac.
            .accessibilityElement(children: .ignore)
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityLabel(Text("editor.icon"))
        .accessibilityIdentifier("editor.icon")
    }
}
