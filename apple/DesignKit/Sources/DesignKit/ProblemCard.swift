import SwiftUI

/// The one card for a bad moment (offline, a failed purchase, a sync error): what happened, what to
/// check, then what to do about it. Retry first, then a way to reach Soma Labs. Calm on purpose:
/// a tinted surface and one symbol, no illustration. The caller words the title and the message
/// (the app's catalog); the two buttons are DesignKit's.
///
/// `tone` picks the tint: `.warning` (orange) for a state that fixes itself, such as offline;
/// `.error` (red) for something that failed. No haptic of its own (never on appear, UX-HAPT-02):
/// the screen whose action failed plays `.error` on that action.
public struct ProblemCard: View {
    public enum Tone: Sendable, Equatable {
        case warning, error

        var color: Color {
            switch self {
            case .warning: .orange
            case .error: .red
            }
        }
    }

    private let title: String
    private let message: String
    private let systemImage: String
    private let tone: Tone
    private let retry: (() -> Void)?
    private let support: (() -> Void)?
    private let identifier: String

    public init(
        title: String, message: String, systemImage: String, tone: Tone = .error, identifier: String,
        retry: (() -> Void)? = nil, support: (() -> Void)? = nil
    ) {
        self.title = title
        self.message = message
        self.systemImage = systemImage
        self.tone = tone
        self.identifier = identifier
        self.retry = retry
        self.support = support
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: systemImage)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(tone.color)
                    .frame(width: 22)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .accessibilityElement(children: .combine)
            if retry != nil || support != nil {
                HStack(spacing: 10) {
                    if let retry {
                        Button(action: retry) {
                            Text("problemCard.retry", bundle: DesignKitStrings.bundle)
                        }
                        .modifier(ProblemButtonStyle(prominent: true))
                        .accessibilityIdentifier("\(identifier).retry")
                    }
                    if let support {
                        Button(action: support) {
                            Text("problemCard.support", bundle: DesignKitStrings.bundle)
                        }
                        .modifier(ProblemButtonStyle(prominent: retry == nil))
                        .accessibilityIdentifier("\(identifier).support")
                    }
                }
                .controlSize(.small)
                .padding(.leading, 32)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tone.color.opacity(0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(identifier)
    }
}

/// Retry is the prominent button; the support button stays quiet beside it.
private struct ProblemButtonStyle: ViewModifier {
    let prominent: Bool

    func body(content: Content) -> some View {
        #if os(visionOS) || os(watchOS)
        if prominent {
            content.buttonStyle(.borderedProminent)
        } else {
            content.buttonStyle(.bordered)
        }
        #else
        if prominent {
            content.buttonStyle(.glassProminent)
        } else {
            content.buttonStyle(.glass)
        }
        #endif
    }
}

#Preview("ProblemCard") {
    VStack(spacing: 16) {
        ProblemCard(
            title: "Hors ligne", message: "Tes changements restent sur cet appareil et partiront au retour du réseau.",
            systemImage: "wifi.slash", tone: .warning, identifier: "preview.offline")
        ProblemCard(
            title: "L'achat n'a pas abouti", message: "Vérifie ta connexion et ton compte Apple, puis réessaie.",
            systemImage: "exclamationmark.triangle", identifier: "preview.purchase", retry: {}, support: {})
    }
    .padding()
}
