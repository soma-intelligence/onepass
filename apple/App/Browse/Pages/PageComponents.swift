import DesignKit
import SwiftUI

/// Code to type in a terminal, selectable, with a copy button.
struct CodeBox: View {
    let code: String
    let onCopy: (String) -> Void

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Space.s) {
            Text(code)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                onCopy(code)
            } label: {
                Image(systemName: "doc.on.doc")
                    .foregroundStyle(.secondaryInk)
                    .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .help(Text("Copier"))
            .accessibilityLabel(Text("Copier"))
        }
        .padding(Theme.Space.m)
        .background(.fill.tertiary, in: .rect(cornerRadius: Theme.RX.Radius.chip, style: .continuous))
    }
}
