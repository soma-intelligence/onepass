#if os(iOS)
import DesignKit
import SwiftUI

/// The first screen of the onboarding on iPhone and iPad: the mark where the splash leaves it, on
/// the same ground, the name, then one primary action at the bottom. The other ways to start (pair,
/// restore, shared device) wait in a sheet, for those who need them. The Mac keeps `WelcomeStep` in
/// its two-column layout.
struct WelcomeScreen: View {
    @Bindable var model: OnboardingModel
    @State private var showOptions = false
    /// The way chosen in the sheet, taken once the sheet is gone (the step change replaces this screen).
    @State private var pending: WelcomeChoice?

    /// The mark, in points: the splash's tile.
    private static let markSize: CGFloat = 96

    var body: some View {
        // Scrolls only when the largest text sizes outgrow the screen.
        ViewThatFits(in: .vertical) {
            page
            ScrollView { page }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        // The launch ground (`LaunchBackground`, the splash's), plain.
        .background { Color("LaunchBackground").ignoresSafeArea() }
        .sheet(isPresented: $showOptions, onDismiss: takePending) {
            WelcomeOptionsSheet(choices: sheetChoices) { choice in
                pending = choice
                showOptions = false
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .animation(Motion.fade, value: model.iCloudVault)
        .animation(Motion.fade, value: model.iCloudLookupSlow)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("onboarding.welcomeScreen")
    }

    private var page: some View {
        VStack(spacing: 0) {
            Spacer(minLength: Theme.Space.xxxl)
            VStack(spacing: Theme.Space.xl) {
                AppGlyph(size: Self.markSize).accessibilityHidden(true)
                Text(verbatim: "Cléon")
                    .font(.largeTitle.bold())
                    .accessibilityAddTraits(.isHeader)
            }
            Spacer(minLength: Theme.Space.xxxl)
            actions
                .frame(maxWidth: 440)
        }
        .padding(.horizontal, Theme.Space.xl)
        .padding(.bottom, Theme.Space.l)
    }

    // MARK: Actions

    private var actions: some View {
        VStack(spacing: Theme.Space.m) {
            switch model.iCloudVault {
            case .unknown where model.lookingInICloudFirst, .checking where model.lookingInICloudFirst:
                // A few seconds at most: a found vault replaces this screen (spec 2026-11-25).
                ProgressView()
                    .frame(minHeight: 120)
                    .accessibilityLabel(Text("onboarding.welcome.lookingInICloud"))
                    .accessibilityIdentifier("onboarding.lookingInICloud")
            case .joinable where model.foundAccounts.count > 1:
                // Several accounts in iCloud Keychain: tap one, then its master password.
                FoundAccountsList(model: model)
                otherWaysButton
            case .joinable:
                primaryButton("onboarding.welcome.iCloudJoin", identifier: "onboarding.iCloudJoin") {
                    model.choose(.iCloud)
                }
                otherWaysButton
            case .needsKey:
                // A vault in iCloud whose key this device cannot read: creating would be refused,
                // the other device hands the key over.
                Text("onboarding.welcome.vaultInICloudNeedsKey")
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, Theme.Space.xs)
                    .accessibilityIdentifier("onboarding.vaultInICloud")
                primaryButton("onboarding.welcome.pair", identifier: "onboarding.pair") { model.choose(.pair) }
                otherWaysButton
            default:
                primaryButton("onboarding.welcome.create", identifier: "onboarding.create") { model.choose(.create) }
                otherWaysButton
            }
        }
    }

    private func primaryButton(
        _ title: LocalizedStringResource, identifier: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) { ActionLabel(title: title) }
            .buttonStyle(.glassProminent)
            .buttonBorderShape(.capsule)
            .tint(Theme.accent)
            .accessibilityIdentifier(identifier)
    }

    private var otherWaysButton: some View {
        Button { showOptions = true } label: { ActionLabel(title: "onboarding.welcome.otherWays") }
            .neutralGlass()
            .buttonBorderShape(.capsule)
            .accessibilityIdentifier("onboarding.otherWays")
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

/// The label of a button as wide as the screen: two lines at the accessibility sizes.
private struct ActionLabel: View {
    let title: LocalizedStringResource
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        Text(title)
            .font(.headline)
            .lineLimit(typeSize.isAccessibilitySize ? 2 : 1)
            .minimumScaleFactor(0.8)
            .frame(maxWidth: .infinity)
            .frame(minHeight: 52)
    }
}

/// A way to start picked in the "other ways" sheet.
private enum WelcomeChoice {
    case path(OnboardingPath)
    case sharedDevice
}

// MARK: - Other ways

/// "Autres options": the remaining ways, one row each.
private struct WelcomeOptionsSheet: View {
    enum Choice: String, Identifiable {
        case pair, restore, sharedDevice
        var id: String { rawValue }
    }

    let choices: [Choice]
    let choose: (WelcomeChoice) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.lx) {
                Text("onboarding.welcome.otherWays")
                    .font(.title2.bold())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                OnboardingRows {
                    ForEach(choices) { choice in row(choice) }
                }
            }
            .padding(.horizontal, Theme.Space.xl)
            .padding(.top, Theme.Space.xxl)
            .padding(.bottom, Theme.Space.xl)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background { Theme.page.ignoresSafeArea() }
        .accessibilityIdentifier("onboarding.otherWaysSheet")
    }

    @ViewBuilder private func row(_ choice: Choice) -> some View {
        switch choice {
        case .pair:
            OnboardingLinkRow(title: Text("onboarding.welcome.pair")) { choose(.path(.pair)) }
                .accessibilityIdentifier("onboarding.pair")
        case .restore:
            OnboardingLinkRow(title: Text("onboarding.welcome.restore")) { choose(.path(.restore)) }
                .accessibilityIdentifier("onboarding.restore")
        case .sharedDevice:
            OnboardingLinkRow(title: Text("onboarding.welcome.sharedDevice")) { choose(.sharedDevice) }
                .accessibilityIdentifier("onboarding.sharedDevice")
        }
    }
}
#endif
