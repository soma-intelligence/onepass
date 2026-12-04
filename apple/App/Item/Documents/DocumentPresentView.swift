import DesignKit
import SwiftUI
import VaultKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// "Présenter" (spec 2026-12-04 documents-ready, section 3.2): a paper shown at a counter or a
/// border. White page, screen at full brightness (restored on close), the screen never dims while
/// shown, the scans first, then the key fields in large type. Everything comes from this device:
/// it works offline. The number is in clear (the owner chose to show the paper), and hidden while
/// the screen is captured, like the rest of the app. Closed by the lock (`AppModel.resetNavigation`).
struct DocumentPresentView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    let ref: ItemRef

    @State private var item: FfiItem?
    @State private var failed = false
    /// Images read so far, by attachment id; `nil` value: not on this device (yet).
    @State private var images: [String: PlatformImage?] = [:]
    #if os(iOS)
    @State private var brightness: CGFloat?
    #endif

    var body: some View {
        ZStack(alignment: .topTrailing) {
            Color.white.ignoresSafeArea()
            if let item {
                ScrollView {
                    page(item)
                        .padding(.horizontal, 24)
                        .padding(.top, 56)
                        .padding(.bottom, 32)
                        .frame(maxWidth: 640)
                        .frame(maxWidth: .infinity)
                }
                .scrollIndicators(.hidden)
            } else if failed {
                ContentUnavailableView("documents.present.unavailable", systemImage: "doc.questionmark")
                    .foregroundStyle(.black)
            } else {
                ProgressView().tint(.black)
            }
            Button {
                dismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.black)
                    .frame(width: 44, height: 44)
                    .background(.black.opacity(0.06), in: Circle())
            }
            .buttonStyle(.plain)
            .padding(16)
            .keyboardShortcut(.cancelAction)
            .accessibilityLabel(Text("common.close"))
            .accessibilityIdentifier("documents.present.close")
        }
        .environment(\.colorScheme, .light)
        .task(id: ref) { await load() }
        .onAppear { brighten() }
        .onDisappear { restore() }
        .accessibilityIdentifier("documents.present")
    }

    @ViewBuilder private func page(_ item: FfiItem) -> some View {
        VStack(alignment: .leading, spacing: 24) {
            VStack(alignment: .leading, spacing: 4) {
                Text(CoreLabels.typeName(item.itemType).uppercased())
                    .font(.footnote.weight(.bold))
                    .tracking(1.2)
                    .foregroundStyle(.black.opacity(0.55))
                Text(item.title)
                    .font(.largeTitle.weight(.bold))
                    .foregroundStyle(.black)
            }
            ForEach(DocumentPresentation.images(of: item), id: \.id) { attachment in
                scan(attachment)
            }
            VStack(alignment: .leading, spacing: 18) {
                ForEach(Array(DocumentPresentation.fields(of: item).enumerated()), id: \.offset) { _, field in
                    fieldRow(field, type: item.itemType)
                }
            }
        }
    }

    @ViewBuilder private func scan(_ attachment: FfiAttachment) -> some View {
        switch images[attachment.id] {
        case .some(.some(let image)):
            image.swiftUI
                .resizable()
                .aspectRatio(contentMode: .fit)
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay {
                    if captured {
                        RoundedRectangle(cornerRadius: 14, style: .continuous).fill(.gray.opacity(0.9))
                    }
                }
                .accessibilityLabel(Text(attachment.name))
        case .some(.none):
            Label("item.fileHasntReachedDevice", systemImage: "icloud.slash")
                .font(.callout)
                .foregroundStyle(.black.opacity(0.55))
        case .none:
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(.black.opacity(0.05))
                .aspectRatio(1.42, contentMode: .fit)
                .overlay { ProgressView().tint(.black) }
        }
    }

    @ViewBuilder private func fieldRow(_ field: FfiField, type: FfiItemType) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(field.displayLabel(itemType: type).uppercased())
                .font(.caption.weight(.semibold))
                .tracking(0.8)
                .foregroundStyle(.black.opacity(0.5))
            switch field.value {
            case .barcode(let value, let format):
                if let image = BarcodeRenderer.image(value, format: format), !captured {
                    Image(decorative: image, scale: 1)
                        .resizable()
                        .interpolation(.none)
                        .aspectRatio(contentMode: .fit)
                        .frame(maxHeight: format == .qr || format == .aztec ? 280 : 140)
                        .accessibilityLabel(Text(value))
                }
                valueText(value, secret: false)
            case .concealed(let value):
                valueText(value, secret: true)
            default:
                valueText(Self.text(field.value), secret: false)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func valueText(_ text: String, secret: Bool) -> some View {
        Text(secret && captured ? String(repeating: "•", count: 8) : text)
            .font(.system(.title, design: secret ? .monospaced : .default).weight(.semibold))
            .foregroundStyle(.black)
            .minimumScaleFactor(0.5)
            .lineLimit(2)
            .textSelection(.disabled)
    }

    static func text(_ value: FfiFieldValue) -> String {
        switch value {
        case .text(let v), .menu(let v): CoreLabels.menuOption(v.trimmingCharacters(in: .whitespacesAndNewlines))
        case .date(let d): FieldDates.long(d)
        case .monthYear(let year, let month): String(format: "%02d/%04d", month, year)
        case .phone(let v): v
        default: ""
        }
    }

    // MARK: - Loading

    private func load() async {
        do {
            let loaded = try await model.session.loadItem(vaultID: ref.vaultID, itemID: ref.itemID)
            item = loaded
            for attachment in DocumentPresentation.images(of: loaded) {
                let bytes = try? await model.session.attachmentData(
                    itemID: loaded.id, vaultID: loaded.vaultId, attachmentID: attachment.id)
                images[attachment.id] = .some(bytes.flatMap(PlatformImage.init(data:)))
            }
        } catch {
            failed = true
        }
    }

    // MARK: - Screen

    private func brighten() {
        #if os(iOS)
        UIApplication.shared.isIdleTimerDisabled = true
        if let screen = Self.screen {
            brightness = screen.brightness
            screen.brightness = 1
        }
        #endif
    }

    private func restore() {
        #if os(iOS)
        UIApplication.shared.isIdleTimerDisabled = false
        if let brightness, let screen = Self.screen { screen.brightness = brightness }
        brightness = nil
        #endif
    }

    #if os(iOS)
    private static var screen: UIScreen? {
        UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.screen }.first
    }
    #endif
}

/// A decoded image of either platform.
struct PlatformImage {
    #if os(macOS)
    let image: NSImage
    init?(data: Data) {
        guard let image = NSImage(data: data) else { return nil }
        self.image = image
    }
    var swiftUI: Image { Image(nsImage: image) }
    #else
    let image: UIImage
    init?(data: Data) {
        guard let image = UIImage(data: data) else { return nil }
        self.image = image
    }
    var swiftUI: Image { Image(uiImage: image) }
    #endif
}

/// The papers' banner of the item detail: the soonest planned trip this passport or ID card will
/// not do for (`TripDocumentCheck`).
struct TripDocumentBanner: View {
    let warning: TripDocumentWarning

    var body: some View {
        let date = warning.trip.start.formatted(.dateTime.day().month(.wide))
        Label {
            Text(Self.message(warning.level, deadlineType: warning.deadline.itemType, date: date))
        } icon: {
            Image(systemName: "airplane.circle.fill")
        }
        .font(.callout)
        .foregroundStyle(warning.level == .underSixMonths ? Color.orange : Color.red)
        .padding(.horizontal, Theme.Space.l)
        .accessibilityIdentifier("documents.tripWarning")
    }

    static func message(_ level: TripDocumentWarning.Level, deadlineType: FfiItemType, date: String) -> String {
        switch (level, deadlineType) {
        case (.expiresBeforeTrip, .passport): String(localized: "documents.trip.passport.before \(date)")
        case (.expiresDuringTrip, .passport): String(localized: "documents.trip.passport.during \(date)")
        case (.underSixMonths, _): String(localized: "documents.trip.passport.sixMonths \(date)")
        case (.expiresBeforeTrip, _): String(localized: "documents.trip.idCard.before \(date)")
        case (.expiresDuringTrip, _): String(localized: "documents.trip.idCard.during \(date)")
        }
    }
}
