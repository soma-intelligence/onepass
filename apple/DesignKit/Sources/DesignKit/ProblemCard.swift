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
    private let dismiss: (() -> Void)?
    private let identifier: String

    public init(
        title: String, message: String, systemImage: String, tone: Tone = .error, identifier: String,
        retry: (() -> Void)? = nil, support: (() -> Void)? = nil, dismiss: (() -> Void)? = nil
    ) {
        self.title = title
        self.message = message
        self.systemImage = systemImage
        self.tone = tone
        self.identifier = identifier
        self.retry = retry
        self.support = support
        self.dismiss = dismiss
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
            .padding(.trailing, dismiss == nil ? 0 : 24)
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
        .overlay(alignment: .topTrailing) {
            if let dismiss {
                // A card that has said its piece can go: the screen keeps a quiet line instead.
                Button(action: dismiss) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                        .frame(width: 30, height: 30)
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .padding(6)
                .accessibilityLabel(Text("problemCard.dismiss", bundle: DesignKitStrings.bundle))
                .accessibilityIdentifier("\(identifier).dismiss")
            }
        }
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
        ProblemStatusLine(
            text: "Hors ligne", systemImage: "wifi.slash", tone: .warning, identifier: "preview.offline.line")
        ProblemStatusLine(
            text: "La synchro a échoué", systemImage: "exclamationmark.arrow.triangle.2.circlepath",
            identifier: "preview.sync.line", retry: {})
    }
    .padding()
}

/// What a `ProblemCard` becomes once it was seen: one line, a small tinted symbol and the state, with
/// Réessayer at the end when there is something to retry. Says the state for as long as it lasts
/// without taking the screen.
public struct ProblemStatusLine: View {
    private let text: String
    private let systemImage: String
    private let tone: ProblemCard.Tone
    private let identifier: String
    private let retry: (() -> Void)?

    public init(
        text: String, systemImage: String, tone: ProblemCard.Tone = .error, identifier: String,
        retry: (() -> Void)? = nil
    ) {
        self.text = text
        self.systemImage = systemImage
        self.tone = tone
        self.identifier = identifier
        self.retry = retry
    }

    public var body: some View {
        HStack(spacing: 8) {
            Label {
                Text(text)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: systemImage)
                    .foregroundStyle(tone.color)
            }
            .font(.footnote)
            .accessibilityElement(children: .combine)
            Spacer(minLength: 0)
            if let retry {
                Button(action: retry) {
                    Text("problemCard.retry", bundle: DesignKitStrings.bundle)
                        .font(.footnote.weight(.semibold))
                }
                .buttonStyle(.borderless)
                .accessibilityIdentifier("\(identifier).retry")
            }
        }
        .padding(.horizontal, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(identifier)
    }
}
