#if os(iOS)
import DesignKit
import PhotosUI
import SwiftUI
import UIKit
import VaultKit

/// Reads a card from a screenshot (a bank app's virtual card) or from the clipboard (an image,
/// or the number copied from the bank app), on the device. Hands the card over once, to fill a
/// new credit card. Nothing read is logged or kept: the image is dropped once read.
@MainActor @Observable
final class CardCaptureModel {
    enum Phase: Equatable {
        case idle
        case reading
        case failed(String)
    }

    var phase: Phase = .idle
    var pick: PhotosPickerItem?

    /// What the screenshot or clipboard held. `virtual` is true for a screenshot: a card shown
    /// in an app is a virtual one far more often than not (the switch stays editable).
    func read(_ item: PhotosPickerItem) async -> (card: ScannedCard, virtual: Bool)? {
        phase = .reading
        defer { pick = nil }
        guard let data = try? await item.loadTransferable(type: Data.self) else {
            phase = .failed(String(localized: "cardCapture.error.image"))
            return nil
        }
        return await read(imageData: data, virtual: true)
    }

    func readClipboard() async -> (card: ScannedCard, virtual: Bool)? {
        phase = .reading
        let board = UIPasteboard.general
        if board.hasImages, let image = board.image, let data = image.pngData() {
            return await read(imageData: data, virtual: true)
        }
        if board.hasStrings, let text = board.string, let card = CardTextParser.parse(text: text) {
            phase = .idle
            return (card, true)
        }
        phase = .failed(String(localized: "cardCapture.error.clipboard"))
        return nil
    }

    private func read(imageData: Data, virtual: Bool) async -> (card: ScannedCard, virtual: Bool)? {
        do {
            let card = try await CardImageReader.read(imageData: imageData)
            phase = .idle
            return (card, virtual)
        } catch CardImageReader.Failure.noCard {
            phase = .failed(String(localized: "cardCapture.error.noCard"))
        } catch {
            phase = .failed(String(localized: "cardCapture.error.image"))
        }
        return nil
    }

    var failure: String? {
        if case .failed(let message) = phase { return message }
        return nil
    }
}

/// The two ways in, side by side: "Capture d'écran" (the photo picker, screenshots first) and
/// "Coller". Used at the top of a new credit card's editor and in "Que veux-tu ajouter ?".
struct CardCaptureButtons: View {
    let onCard: (ScannedCard, Bool) -> Void
    @State private var model = CardCaptureModel()

    var body: some View {
        @Bindable var model = model
        HStack(spacing: Theme.Space.s) {
            PhotosPicker(
                selection: $model.pick,
                matching: .any(of: [.screenshots, .images]),
                preferredItemEncoding: .current
            ) {
                Label("cardCapture.screenshot", systemImage: "photo.on.rectangle")
                    .frame(maxWidth: .infinity)
            }
            .accessibilityIdentifier("cardCapture.screenshot")
            Button {
                Task { if let read = await model.readClipboard() { onCard(read.card, read.virtual) } }
            } label: {
                Label("cardCapture.paste", systemImage: "doc.on.clipboard")
                    .frame(maxWidth: .infinity)
            }
            .accessibilityIdentifier("cardCapture.paste")
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
        .disabled(model.phase == .reading)
        .overlay {
            if model.phase == .reading { ProgressView() }
        }
        .onChange(of: model.pick) { _, item in
            guard let item else { return }
            Task { if let read = await model.read(item) { onCard(read.card, read.virtual) } }
        }
        .alert(
            Text("cardCapture.error.title"),
            isPresented: Binding(get: { model.failure != nil }, set: { if !$0 { model.phase = .idle } })
        ) {
            Button("common.ok") { model.phase = .idle }
        } message: {
            Text(model.failure ?? "")
        }
    }
}

/// Top of a new credit card's editor: fill it from a screenshot instead of typing.
struct CardCaptureCard: View {
    let onCard: (ScannedCard, Bool) -> Void
    @State private var filled = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: 2) {
                Text(filled ? "cardCapture.filled.title" : "cardCapture.title")
                    .font(.headline)
                Text(filled ? "cardCapture.filled.hint" : "cardCapture.hint")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            CardCaptureButtons { card, virtual in
                filled = true
                onCard(card, virtual)
            }
        }
        .padding(Theme.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.fill.quaternary, in: .rect(cornerRadius: 16, style: .continuous))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("cardCapture.card")
    }
}

extension ScannedCard {
    /// "Visa •••• 1111": the title of a card made from a scan.
    var suggestedTitle: String {
        let network = CardNetworkBadge.CardNetwork.detect(number: number)
        return "\(network.name) •••• \(last4)"
    }
}
#endif
