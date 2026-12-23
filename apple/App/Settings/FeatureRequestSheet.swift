import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Réglages > Suggérer une idée: the person picks what kind of message it is, types it,
/// may leave an email, and Envoyer sends it to Soma Labs (`FeatureRequestClient`, unchanged).
/// The kind as chips, the text on its own card, one large Envoyer at the bottom, then a line that
/// says it was sent. Nothing from the vault is read or sent. On an error the text stays, so nothing
/// typed is lost.
struct FeatureRequestSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var message = ""
    @State private var email = ""
    @State private var kind = Kind.idea
    @State private var phase = Phase.editing
    @State private var failure: FeatureRequestError?
    @FocusState private var focus: Field?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var client = FeatureRequestClient()

    /// `kind` presets the chip: `.bug` from a "Signaler le problème" button of a `ProblemCard`.
    init(kind: Kind = .idea, client: FeatureRequestClient = FeatureRequestClient()) {
        _kind = State(initialValue: kind)
        self.client = client
    }

    enum Phase: Equatable {
        case editing, sending, sent
    }

    private enum Field: Hashable { case message, email }

    /// What the message is about. The request has no field for it and its call stays as it is,
    /// so the kind travels as a short English tag in front of the text ("[bug] …"): stable
    /// whatever the app's language, and easy to sort on the Soma Labs side.
    enum Kind: String, CaseIterable, Identifiable {
        case idea, improvement, bug, other
        var id: String { rawValue }
        var title: LocalizedStringKey { LocalizedStringKey("featureRequest.kind." + rawValue) }
        var tag: String { "[\(rawValue)] " }
    }

    static let table = "FeatureRequest"
    /// How long the thank-you screen stays before the sheet closes: long enough to read it.
    private static let thanksDelay: Duration = .seconds(2.2)
    /// The tag goes in front of the text, so the text keeps room for the longest tag.
    private static let messageLimit = FeatureRequestClient.maximumLength - Kind.allCases.map(\.tag.count).max()!
    /// From here the counter shows, so the limit never comes as a surprise.
    private static let counterWarning = messageLimit - 200

    private typealias RX = Theme.RX

    private var canSend: Bool { phase == .editing && FeatureRequestClient.canSend(message) }

    var body: some View {
        NavigationStack {
            Group {
                if phase == .sent {
                    thanks
                        .transition(.opacity)
                } else {
                    form
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(RX.Palette.pageBackground.color)
            .navigationTitle(Text("featureRequest.title", tableName: Self.table))
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                if phase != .sent {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(role: .close) { dismiss() }
                            .disabled(phase == .sending)
                            .accessibilityIdentifier("settings.featureRequest.cancel")
                            .tint(.primary)
                    }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 560)
        #endif
        .interactiveDismissDisabled(phase == .sending)
        .dbHaptic(.success, trigger: phase == .sent)
        .animation(Motion.layout(reduceMotion: reduceMotion), value: phase)
        .onChange(of: message) {
            if message.count > Self.messageLimit {
                message = String(message.prefix(Self.messageLimit))
            }
            if failure == .messageTooShort || failure == .messageTooLong { failure = nil }
        }
        .onChange(of: email) {
            if failure == .invalidEmail { failure = nil }
        }
        .task(id: phase) {
            guard phase == .sent else { return }
            try? await Task.sleep(for: Self.thanksDelay)
            dismiss()
        }
    }

    // MARK: Form

    private var form: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: RX.Space.xl) {
                kinds
                VStack(alignment: .leading, spacing: RX.Space.m) {
                    messageCard
                    emailField
                    if let failure {
                        errorNote(failure)
                            .transition(.opacity)
                    }
                    privacyNote
                }
            }
            .padding(.horizontal, RX.Space.gutter)
            .padding(.top, RX.Space.s)
            .padding(.bottom, RX.Space.xl)
            .animation(Motion.layout(reduceMotion: reduceMotion), value: failure)
        }
        #if !os(visionOS)
        .scrollDismissesKeyboard(.interactively)
        #endif
        // Envoyer stays in reach above the keyboard, the one action of the page.
        .safeAreaInset(edge: .bottom) { sendBar }
    }

    private var kinds: some View {
        FlowLayout(spacing: RX.Space.s) {
            ForEach(Kind.allCases) { item in
                Button {
                    kind = item
                } label: {
                    RXChip(Text(item.title), selected: kind == item)
                }
                .buttonStyle(.plain)
                .disabled(phase != .editing)
                .accessibilityIdentifier("settings.featureRequest.kind.\(item.rawValue)")
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text("featureRequest.kind.title"))
        .dbHaptic(.selection, trigger: kind)
    }

    /// The text on its own card, the counter in its corner once the end is near.
    private var messageCard: some View {
        VStack(alignment: .trailing, spacing: RX.Space.s) {
            TextField(text: $message, prompt: Text("featureRequest.message.prompt", tableName: Self.table).inkPrompt,
                      axis: .vertical) {
                Text("featureRequest.message.label", tableName: Self.table)
            }
            .rxFont(.body)
            .lineLimit(6 ... 12)
            .focused($focus, equals: .message)
            .disabled(phase != .editing)
            .accessibilityLabel(Text("featureRequest.message.label", tableName: Self.table))
            .accessibilityIdentifier("settings.featureRequest.message")
            if message.count >= Self.counterWarning {
                Text("featureRequest.count \(message.count)", tableName: Self.table)
                    .rxFont(.caption)
                    .monospacedDigit()
                    .foregroundStyle(RX.Palette.warning.color)
                    .accessibilityLabel(Text("featureRequest.count.a11y \(message.count)", tableName: Self.table))
                    .accessibilityIdentifier("settings.featureRequest.count")
            }
        }
        .padding(RX.Space.l)
        .background(RX.Palette.cardBackground.color, in: .rect(cornerRadius: RX.Radius.card, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous)
                .strokeBorder(focus == .message ? Theme.controlTint : .clear, lineWidth: 1.5)
        }
        .contentShape(.rect)
        .onTapGesture { focus = .message }
    }

    private var emailField: some View {
        TextField(text: $email, prompt: Text("featureRequest.email.prompt", tableName: Self.table).inkPrompt) {
            Text("featureRequest.email.label", tableName: Self.table)
        }
        .rxFont(.body)
        .textContentType(.emailAddress)
        #if os(iOS) || os(visionOS)
        .keyboardType(.emailAddress)
        .textInputAutocapitalization(.never)
        #endif
        .autocorrectionDisabled()
        .focused($focus, equals: .email)
        .disabled(phase != .editing)
        .submitLabel(.send)
        .onSubmit(send)
        .accessibilityLabel(Text("featureRequest.email.label", tableName: Self.table))
        .accessibilityIdentifier("settings.featureRequest.email")
        .padding(.horizontal, RX.Space.l)
        .frame(minHeight: RX.Metrics.minTapTarget + RX.Space.s)
        .background(RX.Palette.cardBackground.color, in: .rect(cornerRadius: RX.Radius.card, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous)
                .strokeBorder(focus == .email ? Theme.controlTint : .clear, lineWidth: 1.5)
        }
    }

    private var privacyNote: some View {
        Text("featureRequest.footer", tableName: Self.table)
            .rxFont(.footnote)
            .foregroundStyle(RX.Palette.textSecondary.color)
    }

    private func errorNote(_ failure: FeatureRequestError) -> some View {
        StateNote(Text(Self.errorKey(failure), tableName: Self.table))
            .rxFont(.callout)
            .accessibilityIdentifier("settings.featureRequest.error")
    }

    /// One full width Envoyer, disabled until there is something to send; a spinner while it goes.
    private var sendBar: some View {
        Button(action: send) {
            Group {
                if phase == .sending {
                    ProgressView()
                        .tint(RX.Palette.onAccent.color)
                        .accessibilityLabel(Text("featureRequest.sending", tableName: Self.table))
                        .accessibilityIdentifier("settings.featureRequest.sending")
                } else {
                    Text("featureRequest.send", tableName: Self.table)
                }
            }
            .rxFont(.bodyMedium)
            .frame(maxWidth: .infinity, minHeight: RX.Metrics.minTapTarget + RX.Space.xs)
        }
        .buttonStyle(.glassProminent)
        .tint(RX.Palette.accent.color)
        .disabled(!canSend)
        .keyboardShortcut(.defaultAction)
        .padding(.horizontal, RX.Space.gutter)
        .padding(.vertical, RX.Space.s)
        // Opaque: text scrolled behind Envoyer never fights its label.
        .background(RX.Palette.pageBackground.color)
        .accessibilityIdentifier("settings.featureRequest.send")
    }

    // MARK: Thanks

    private var thanks: some View {
        VStack(spacing: RX.Space.l) {
            Image(systemName: "checkmark")
                .font(.largeTitle.weight(.semibold))
                .foregroundStyle(RX.Palette.positive.color)
                .accessibilityHidden(true)
            Text("featureRequest.sent", tableName: Self.table)
                .rxFont(.headline)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .multilineTextAlignment(.center)
        }
        .padding(RX.Space.xl)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("settings.featureRequest.sent")
    }

    private func send() {
        guard canSend else { return }
        failure = nil
        focus = nil
        phase = .sending
        let idea = FeatureRequest.current(message: kind.tag + message, email: email)
        Task {
            do throws(FeatureRequestError) {
                try await client.send(idea)
                phase = .sent
            } catch {
                failure = error
                phase = .editing
            }
        }
    }

    static func errorKey(_ error: FeatureRequestError) -> LocalizedStringKey {
        switch error {
        case .messageTooShort: "featureRequest.error.tooShort"
        case .messageTooLong: "featureRequest.error.tooLong"
        case .invalidEmail: "featureRequest.error.invalidEmail"
        case .rateLimited: "featureRequest.error.rateLimited"
        case .server: "featureRequest.error.server"
        case .network: "featureRequest.error.network"
        }
    }
}
