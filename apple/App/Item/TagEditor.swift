import DesignKit
import SwiftUI
import VaultKit

/// Tags of the item: chips with a remove button, a field to add one (Return adds), and the tags
/// already used elsewhere offered as suggestions.
struct TagEditor: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: ItemDraft
    @State private var newTag = ""
    /// Room for its prompt at every text size.
    @ScaledMetric(relativeTo: .body) private var fieldWidth: CGFloat = 110

    private var suggestions: [String] {
        let used = Set(draft.item.tags.map { $0.lowercased() })
        let typed = newTag.trimmingCharacters(in: .whitespaces).lowercased()
        let all = Set(model.session.summaries.flatMap(\.tags))
        return all.filter { !used.contains($0.lowercased()) && (typed.isEmpty || $0.lowercased().hasPrefix(typed)) }
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            .prefix(6)
            .map { $0 }
    }

    var body: some View {
        FlowLayout(spacing: Theme.Space.s) {
            ForEach(draft.item.tags, id: \.self) { tag in
                Button {
                    draft.removeTag(tag)
                } label: {
                    HStack(spacing: Theme.Space.s) {
                        Text(tag)
                        Image(systemName: "xmark").font(.footnote).foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    }
                    .tagChip()
                }
                .buttonStyle(.plain)
                .visionHoverEffect()
                .help("item.removeTag")
                .accessibilityLabel(Text("item.removeTag \(tag)"))
            }
            HStack(spacing: Theme.Space.s) {
                Image(systemName: "plus").accessibilityHidden(true)
                TextField("item.tag", text: $newTag, prompt: Text("item.addTag").foregroundStyle(Theme.RX.Palette.textSecondary.color))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .onSubmit(add)
                    .fieldInput(.text)
                    .accessibilityLabel(Text("item.addTag"))
                    .frame(minWidth: 60, idealWidth: fieldWidth, maxWidth: fieldWidth)
                    .accessibilityIdentifier("editor.tag")
            }
            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            .frame(minHeight: Theme.RX.Metrics.minTapTarget)
        }
        let suggestions = suggestions
        if !suggestions.isEmpty {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Theme.Space.s) {
                    ForEach(suggestions, id: \.self) { tag in
                        Button {
                            draft.addTag(tag)
                            newTag = ""
                        } label: {
                            Text(verbatim: tag).font(.callout)
                                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                                .tagChip()
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private func add() {
        draft.addTag(newTag)
        newTag = ""
    }
}

private extension View {
    /// A tag's capsule, in the full height a finger needs.
    func tagChip() -> some View {
        padding(.horizontal, Theme.Space.m)
            .padding(.vertical, Theme.Space.xs)
            .background(.fill.tertiary, in: Capsule())
            .frame(minHeight: Theme.RX.Metrics.minTapTarget)
            .contentShape(.rect)
    }
}

/// Wraps its children onto as many lines as needed (tag chips).
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    /// The child's own size; one wider than the whole line (a long tag at a large text size) takes
    /// the line and wraps inside it.
    private func size(of view: LayoutSubview, line width: CGFloat) -> CGSize {
        let size = view.sizeThatFits(.unspecified)
        guard size.width > width else { return size }
        return view.sizeThatFits(ProposedViewSize(width: width, height: nil))
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, line: CGFloat = 0, widest: CGFloat = 0
        for view in subviews {
            let size = size(of: view, line: width)
            if x > 0, x + size.width > width {
                y += line + spacing
                x = 0
                line = 0
            }
            x += size.width + spacing
            line = max(line, size.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: proposal.width ?? widest, height: y + line)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, line: CGFloat = 0
        for view in subviews {
            let size = size(of: view, line: bounds.width)
            if x > bounds.minX, x + size.width > bounds.maxX {
                y += line + spacing
                x = bounds.minX
                line = 0
            }
            view.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            line = max(line, size.height)
        }
    }
}
