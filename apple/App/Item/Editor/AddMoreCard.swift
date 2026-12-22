import DesignKit
import SwiftUI
import VaultKit

/// "Ajouter plus" in a card of its own: one menu with the template fields folded away (one at a
/// time, or all), the custom field kinds, "Nouvelle section", and the item's first place.
struct AddMoreCard: View {
    @Bindable var editor: ItemEditorModel
    let onAddPlace: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        EditorCard {
            AddRowMenu(title: "item.addMore") {
                let hidden = hiddenRows
                if !hidden.isEmpty {
                    Section {
                        ForEach(hidden, id: \.key) { row in
                            Button(row.label) { change { editor.pin(row.key) } }
                                .accessibilityIdentifier("editor.addField.template.\(row.id)")
                        }
                        if hidden.count > 1 {
                            Button("item.showAll") { change { editor.showAllFields = true } }
                                .accessibilityIdentifier("editor.moreFields")
                        }
                    }
                }
                Menu("Champ personnalisé") {
                    CustomFieldButtons { kind in change { editor.addCustomField(kind: kind) } }
                }
                .accessibilityIdentifier("editor.addField.custom")
                Button("editor.section.new") { change { editor.addSection() } }
                    .accessibilityIdentifier("editor.addSection")
                // With a place, its card has the row that adds another.
                if editor.draft.item.locations.isEmpty {
                    Button("item.addPlace", action: onAddPlace)
                        .accessibilityIdentifier("editor.location")
                }
            }
            .accessibilityIdentifier("editor.addField")
        }
    }

    private func change(_ change: () -> Void) {
        withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { change() }
    }

    /// The folded template fields, in template order.
    private var hiddenRows: [(key: UUID, id: String, label: String)] {
        let item = editor.draft.item
        return editor.draft.editableTemplateSections.flatMap { section in
            let shown = Set(editor.shownRows(section).map(\.key))
            return zip(editor.keys(sectionID: section.id), section.fields).compactMap { key, field in
                shown.contains(key) || field.kind == .passkey || field.kind == .file
                    ? nil : (key, field.id, field.displayLabel(itemType: item.itemType))
            }
        }
    }
}

/// The custom field kinds, one menu entry each.
struct CustomFieldButtons: View {
    let add: (FfiFieldType) -> Void

    private static let kinds: [(kind: FfiFieldType, label: String)] = [
        (.text, String(localized: "item.text")), (.concealed, String(localized: "item.hidden")),
        (.password, String(localized: "term.password")), (.date, String(localized: "Date")),
        (.url, String(localized: "item.url")), (.email, String(localized: "item.email")),
        (.phone, String(localized: "app.phone")), (.location, String(localized: "item.place")),
    ]

    var body: some View {
        ForEach(Self.kinds, id: \.label) { entry in
            Button(entry.label) { add(entry.kind) }
                .accessibilityIdentifier("editor.addField.custom.\(String(describing: entry.kind))")
        }
    }
}
