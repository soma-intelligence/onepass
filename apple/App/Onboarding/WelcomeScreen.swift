#if os(iOS)
import DesignKit
import SwiftUI

/// The first screen of the onboarding on iPhone and iPad, after the Soma News sign-in screen: one
/// gesture by default. The mark large in the middle of the launch ground, floating a little, the
/// name and one line under it, then one primary action at the bottom. The other ways to start
/// (pair, restore, shared device) wait in a sheet, for those who need them. It carries on from the
/// splash, which leaves the mark in the middle of the same ground.
/// The Mac keeps `WelcomeStep` in its two-column layout.
struct WelcomeScreen: View {
    @Bindable var model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showOptions = false
    /// The way chosen in the sheet, taken once the sheet is gone (the step change replaces this screen).
    @State private var pending: WelcomeChoice?
    @State private var floating = false
    @State private var arrived = false

    /// The mark, in points: larger than the splash's 96 pt tile, it grows from it.
    private static let markSize: CGFloat = 132

    var body: some View {
        ZStack {
            WelcomeGround()
            VStack(spacing: 0) {
                Spacer(minLength: 48)
                brand
                Spacer(minLength: 48)
                actions
                    .frame(maxWidth: 440)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 16)
        }
        .sheet(isPresented: $showOptions, onDismiss: takePending) {
            WelcomeOptionsSheet(choices: sheetChoices) { choice in
                pending = choice
                showOptions = false
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .onAppear {
            withAnimation(.spring(duration: 0.8, bounce: 0.15)) { arrived = true }
            if !reduceMotion {
                withAnimation(.easeInOut(duration: 3.2).repeatForever(autoreverses: true)) { floating = true }
            }
        }
        .animation(.smooth(duration: 0.3), value: model.iCloudVault)
        .animation(.smooth(duration: 0.3), value: model.iCloudLookupSlow)
        .sensoryFeedback(.selection, trigger: showOptions) { _, shown in shown }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("onboarding.welcomeScreen")
    }

    // MARK: Brand

    private var brand: some View {
        VStack(spacing: 28) {
            AppGlyph(size: Self.markSize)
                .rotation3DEffect(.degrees(floating ? 7 : -7), axis: (x: 0.15, y: 1, z: 0), perspective: 0.5)
                .offset(y: floating ? -6 : 6)
                .shadow(color: Theme.accent.opacity(0.4), radius: 44, y: 22)
                .accessibilityHidden(true)
            VStack(spacing: 10) {
                Text(verbatim: "Cleon")
                    .font(.system(size: 40, weight: .bold))
                    .tracking(-0.8)
                    .accessibilityAddTraits(.isHeader)
                Text("onboarding.intro.oneplace.title")
                    .font(.system(size: 17))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .opacity(arrived ? 1 : 0)
        .offset(y: arrived ? 0 : 16)
    }

    // MARK: Actions

    private var actions: some View {
        VStack(spacing: 12) {
            switch model.iCloudVault {
            case .unknown where model.lookingInICloudFirst, .checking where model.lookingInICloudFirst:
                // A few seconds at most: a found vault replaces this screen (spec 2026-11-25).
                lookingInICloud(compact: false)
            case .joinable where model.foundAccounts.count > 1:
                // Several accounts in iCloud Keychain: tap one, then its master password.
                FoundAccountsList(model: model)
                otherWaysButton
            case .joinable:
                primaryButton("onboarding.welcome.iCloudJoin", symbol: "icloud", identifier: "onboarding.iCloudJoin") {
                    model.choose(.iCloud)
                }
                otherWaysButton
            case .needsKey:
                // A vault in iCloud whose key this device cannot read: creating would be refused,
                // the other device hands the key over.
                Text("onboarding.welcome.vaultInICloudNeedsKey")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 4)
                    .accessibilityIdentifier("onboarding.vaultInICloud")
                primaryButton("onboarding.welcome.pair", symbol: "qrcode", identifier: "onboarding.pair") {
                    model.choose(.pair)
                }
                otherWaysButton
            default:
                primaryButton("onboarding.welcome.create", symbol: nil, identifier: "onboarding.create") {
                    model.choose(.create)
                }
                otherWaysButton
                if model.iCloudVault == .checking {
                    lookingInICloud(compact: true)
                }
            }
        }
        .opacity(arrived ? 1 : 0)
        .offset(y: arrived ? 0 : 24)
        .animation(.spring(duration: 0.8, bounce: 0.15).delay(0.12), value: arrived)
    }

    private func primaryButton(
        _ title: LocalizedStringResource, symbol: String?, identifier: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if let symbol { Image(systemName: symbol) }
                Text(title)
            }
            .font(.headline)
            .lineLimit(1)
            .minimumScaleFactor(0.8)
            .frame(maxWidth: .infinity)
            .frame(height: 54)
        }
        .buttonStyle(.glassProminent)
        .buttonBorderShape(.capsule)
        .tint(Theme.accent)
        .accessibilityIdentifier(identifier)
    }

    private var otherWaysButton: some View {
        Button { showOptions = true } label: {
            Text(LocalizedStringResource("onboarding.welcome.otherWays", defaultValue: "Autres façons de commencer"))
                .font(.headline)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity)
                .frame(height: 54)
        }
        .buttonStyle(.glass)
        .buttonBorderShape(.capsule)
        .accessibilityIdentifier("onboarding.otherWays")
    }

    private func lookingInICloud(compact: Bool) -> some View {
        Label {
            Text("onboarding.welcome.lookingInICloud")
        } icon: {
            ProgressView().controlSize(.small)
        }
        .font(compact ? .footnote : .subheadline)
        .foregroundStyle(.secondary)
        .frame(minHeight: compact ? 24 : 120)
        .accessibilityIdentifier(compact ? "onboarding.lookingInICloudSlow" : "onboarding.lookingInICloud")
    }

    // MARK: Sheet

    /// What the sheet offers: the ways the primary button does not take. Same rules as the Mac's
    /// `WelcomeStep`: no creation while a vault waits in iCloud, the shared device only beside creation.
    private var sheetChoices: [WelcomeOptionsSheet.Choice] {
        switch model.iCloudVault {
        case .joinable: [.pair, .restore]
        case .needsKey: [.restore]
        default: model.iCloudVault == .checking ? [.restore, .pair] : [.restore, .pair, .sharedDevice]
        }
    }

    private func takePending() {
        guard let choice = pending else { return }
        pending = nil
        switch choice {
        case .path(let path): model.choose(path)
        case .sharedDevice: model.chooseSharedDevice()
        }
    }
}

/// A way to start picked in the "other ways" sheet.
private enum WelcomeChoice {
    case path(OnboardingPath)
    case sharedDevice
}

// MARK: - Ground

/// The launch ground (`LaunchBackground`, the splash's), an indigo glow behind the mark, a little
/// darker at the foot where the buttons sit.
private struct WelcomeGround: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            Color("LaunchBackground")
            RadialGradient(
                colors: [Theme.accent.opacity(scheme == .dark ? 0.32 : 0.18), .clear],
                center: UnitPoint(x: 0.5, y: 0.38), startRadius: 0, endRadius: 340)
            LinearGradient(
                colors: [.clear, (scheme == .dark ? Color.black : Theme.accent).opacity(scheme == .dark ? 0.5 : 0.06)],
                startPoint: .center, endPoint: .bottom)
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}

// MARK: - Other ways

/// "Autres façons de commencer": the remaining ways, one row each.
private struct WelcomeOptionsSheet: View {
    enum Choice: String, Identifiable {
        case pair, restore, sharedDevice
        var id: String { rawValue }
    }

    let choices: [Choice]
    let choose: (WelcomeChoice) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("onboarding.welcome.howToStart")
                    .font(.system(size: 28, weight: .bold))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                    .padding(.top, 28)
                VStack(spacing: 0) {
                    ForEach(Array(choices.enumerated()), id: \.element.id) { index, choice in
                        if index > 0 { Divider().padding(.leading, 62) }
                        row(choice)
                    }
                }
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
        .scrollBounceBehavior(.basedOnSize)
        .accessibilityIdentifier("onboarding.otherWaysSheet")
    }

    @ViewBuilder private func row(_ choice: Choice) -> some View {
        switch choice {
        case .pair:
            rowButton("onboarding.welcome.pair", "onboarding.welcome.pairDetail", symbol: "qrcode",
                      identifier: "onboarding.pair") { choose(.path(.pair)) }
        case .restore:
            rowButton("onboarding.welcome.restore", "onboarding.welcome.restoreDetail", symbol: "doc.text",
                      identifier: "onboarding.restore") { choose(.path(.restore)) }
        case .sharedDevice:
            rowButton("onboarding.welcome.sharedDevice", nil, symbol: "person.2",
                      identifier: "onboarding.sharedDevice") { choose(.sharedDevice) }
        }
    }

    private func rowButton(
        _ title: LocalizedStringResource, _ detail: LocalizedStringResource?, symbol: String,
        identifier: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: symbol)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Theme.accent)
                    .frame(width: 34, height: 34)
                    .background(Theme.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.primary)
                    if let detail {
                        Text(detail)
                            .font(.system(size: 13.5))
                            .foregroundStyle(.secondary)
                    }
                }
                .multilineTextAlignment(.leading)
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 14)
            .frame(minHeight: 64)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(identifier)
    }
}
#endif
