import DesignKit
import SwiftUI
import VaultKit

/// First question of "J'ai déjà Cleon sur un autre appareil" (spec 2b section 6): personal, shared
/// or public. Public is a guest session: a few items lent for a while, nothing kept here.
struct PairingModeStep: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        StepTitle(title: "Mode de l'appareil", subtitle: nil)
        VStack(spacing: Theme.Space.s) {
            option(.personal, "Personnel", "Il est à toi : tout ton coffre, déverrouillage par \(model.biometryName).")
            option(.shared, "Partagé", "Famille ou bureau : ton coffre, sans \(model.biometryName), coffres visibles au choix.")
            option(
                .public, "Public",
                "L'appareil de quelqu'un d'autre : quelques éléments prêtés, en lecture seule, rien n'y reste.")
        }
        // A guest session starts from the guest's QR code, scanned by the phone that lends the items.
        if model.pairDeviceMode != .public {
            Text("pairing.method.title")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
                .padding(.top, Theme.Space.s)
            VStack(spacing: Theme.Space.s) {
                if OnboardingModel.PairMethod.scanAvailable {
                    method(.scan, "Scanner un QR code", "pairing.method.scan.detail")
                }
                method(.type, "Saisir un code", "pairing.method.type.detail")
                method(.showCode, "Afficher un QR code", "pairing.method.show.detail")
            }
        }
    }

    private func option(
        _ mode: FfiDeviceMode, _ title: LocalizedStringResource, _ access: LocalizedStringResource
    ) -> some View {
        PairingChoiceRow(title: title, detail: access, selected: model.pairDeviceMode == mode) {
            model.pairDeviceMode = mode
        }
        .accessibilityIdentifier("pairing.mode.\(DeviceKindText.modeKey(mode))")
    }

    private func method(
        _ method: OnboardingModel.PairMethod, _ title: LocalizedStringResource, _ detail: LocalizedStringResource
    ) -> some View {
        PairingChoiceRow(title: title, detail: detail, selected: model.effectivePairMethod == method) {
            model.pairMethod = method
        }
        .accessibilityIdentifier("pairing.method.\(Self.methodKey(method))")
    }

    private static func methodKey(_ method: OnboardingModel.PairMethod) -> String {
        switch method {
        case .scan: "scan"
        case .type: "type"
        case .showCode: "show"
        }
    }
}

/// One answer of the step: its name, what it means, and the radio mark.
private struct PairingChoiceRow: View {
    let title: LocalizedStringResource
    let detail: LocalizedStringResource
    let selected: Bool
    let select: () -> Void

    var body: some View {
        Button(action: select) {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    Text(title).fontWeight(.semibold)
                    Text(detail)
                        .foregroundStyle(.secondaryInk)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .multilineTextAlignment(.leading)
                Spacer(minLength: 0)
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .font(.title3)
                    .foregroundStyle(selected ? Theme.controlTint : .secondaryInk)
                    .accessibilityHidden(true)
            }
            .padding(Theme.Space.l)
            .contentShape(Rectangle())
            .card(selected: selected)
        }
        .buttonStyle(.plain)
        .visionHoverEffect()
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// Names and symbols of device kinds and modes, shared by the pairing screens and Réglages > Appareils.
enum DeviceKindText {
    static func symbol(_ kind: FfiDeviceKind) -> String {
        switch kind {
        case .phone: "iphone"
        case .tablet: "ipad"
        case .mac: "laptopcomputer"
        case .vision: "visionpro"
        case .other: "desktopcomputer"
        case .android: "candybarphone"
        case .windows, .linux: "desktopcomputer"
        }
    }

    static func kind(_ kind: FfiDeviceKind) -> String {
        switch kind {
        case .phone: "iPhone"
        case .tablet: "iPad"
        case .mac: "Mac"
        case .vision: "Apple Vision Pro"
        case .other: String(localized: "pairing.otherDevice")
        case .android: "Android"
        case .windows: "Windows"
        case .linux: "Linux"
        }
    }

    static func mode(_ mode: FfiDeviceMode) -> String {
        switch mode {
        case .personal: String(localized: "Personnel")
        case .shared: String(localized: "Partagé")
        case .public: String(localized: "Public")
        }
    }

    static func modeKey(_ mode: FfiDeviceMode) -> String {
        switch mode {
        case .personal: "personal"
        case .shared: "shared"
        case .public: "public"
        }
    }
}
