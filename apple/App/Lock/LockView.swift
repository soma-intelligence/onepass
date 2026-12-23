import DesignKit
import SwiftUI
import VaultKit

/// Lock screen: one centered column (on the window's glass on Mac): the app glyph, "Déverrouille
/// Cleon", the account (badge and name), ONE master password field (show or hide button, accent
/// focus ring, shakes on a wrong password) and below it the main action: "Déverrouiller avec
/// Touch ID" (Face ID, Optic ID) while the field is empty and biometric unlock is on, otherwise
/// "Déverrouiller". Return unlocks. The Secret Key is never asked here: it stays in this device's
/// keychain. Biometric unlock is tried at most once per lock presentation, automatically, once this
/// screen has been seen for a moment in an active scene (`BiometricAutoPrompt`): never over the
/// launch screen or the privacy cover, and never again after that prompt answers (success, cancel or
/// failure), whatever scene phases its sheet causes; after it only the button asks. While the system
/// checks, the dial is worked tick by tick; it opens into the vault door on success and unwinds
/// against its stop on a refusal. Mac: Touch ID first. The automatic try runs as soon as the
/// screen is shown in an active scene, and while it is due or up (or Touch ID asked over the
/// browser is up) the screen shows only the glyph, the title and a quiet Touch ID state; the
/// password column appears, focused, only once it answers without unlocking.
struct LockView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(iOS)
    @Environment(\.colorScheme) private var colorScheme
    /// The RX look shows the wallpaper of Accueil behind the dial (`RXWallpaper`), out of focus.
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    @AppStorage(RXWallpaper.storageKey, store: AppModel.browseDefaults) private var wallpaperID = RXWallpaper.automatic
    #endif
    @State private var password = ""
    @State private var revealed = false
    @State private var message: String?
    @State private var lockoutRefresh = 0
    /// Bumped on each refused password: the field shakes.
    @State private var refusals = 0
    /// The keyboard focus of the password field (`SecretInputField` reaches its UIKit field both ways).
    @State private var fieldFocused = false
    /// Bumped on each refused Face ID (Touch ID, Optic ID) try: the dial jiggles against its stop.
    @State private var dialRefusals = 0
    /// "J'ai perdu mon mot de passe ou ma Secret Key" is open.
    @State private var recovering = false
    /// The system biometric check is running: the dial is being worked.
    @State private var biometricCheck = false
    /// This lock screen is in the view hierarchy (the automatic try waits for it).
    @State private var shown = false
    /// The automatic try is taken and its prompt not raised yet (Mac: the password column waits).
    @State private var automaticStarting = false
    /// "Utiliser le mot de passe" on the Touch ID state: the column stays for this lock screen.
    @State private var passwordChosen = false
    /// The automatic check, so "Utiliser le mot de passe" can end it (cancelled, its system sheet
    /// goes away).
    @State private var biometricTask: Task<Void, Never>?
    /// Counts the biometric checks: one given up for the password no longer touches the screen
    /// when it answers at last.
    @State private var biometricRun = 0

    /// The quiet words of this screen: the token on iPhone and iPad (the system's secondary label is
    /// 3.4:1 over the light picture), the vibrant label on the glass of the other platforms.
    private static var quiet: AnyShapeStyle {
        #if os(iOS)
        AnyShapeStyle(Theme.RX.Palette.textSecondary.color)
        #else
        AnyShapeStyle(.secondary)
        #endif
    }

    /// Over a wallpaper every small word takes the full ink, as on the passcode screen of the iPhone:
    /// grey, indigo and red fall to 2.4:1 on a busy picture, black or white stays above 4.5:1 on any
    /// tone under the veil. The field's red ring still marks an error.
    private var overPicture: Bool {
        #if os(iOS)
        wallpaper != nil
        #else
        false
        #endif
    }
    private var quietInk: AnyShapeStyle { overPicture ? AnyShapeStyle(.primary) : Self.quiet }
    private var linkInk: AnyShapeStyle { AnyShapeStyle(overPicture ? Color.primary : Theme.readableAccent) }
    private var errorInk: AnyShapeStyle {
        AnyShapeStyle(overPicture ? Color.primary : Theme.RX.Palette.negative.color)
    }

    private var session: VaultSession { model.session }
    private var unlocking: Bool { session.state == .unlocking }
    private var biometrics: Bool { session.canUseBiometrics }
    /// The Watch is being asked (OP-42): the password field stays usable meanwhile.
    @State private var watchWaiting = false

    /// "Watch tap to approve" when on and enrolled: iPhone only.
    private var watchApproval: WatchApprovalCoordinator? {
        #if os(iOS)
        model.companion.watchApproval.flatMap { $0.isActive ? $0 : nil }
        #else
        nil
        #endif
    }
    /// Dynamic Type: the title, the password field (its text, height and glyphs) grow with the
    /// rest of the screen instead of staying at their design size.
    @ScaledMetric(relativeTo: .title) private var titleSize: CGFloat = Platform.isMac ? 22 : 26
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .body) private var fieldFontSize: CGFloat = Platform.isMac ? 15 : 17
    @ScaledMetric(relativeTo: .body) private var fieldHeight: CGFloat = LockView.baseFieldHeight
    @ScaledMetric(relativeTo: .body) private var revealGlyph: CGFloat = Platform.isMac ? 14 : 17
    @ScaledMetric(relativeTo: .body) private var biometricGlyph: CGFloat = Platform.isMac ? 18 : 22
    @ScaledMetric(relativeTo: .body) private var arrowGlyph: CGFloat = Platform.isMac ? 22 : 28

    #if os(macOS)
    private static let glyphSize: CGFloat = 72
    private static let baseFieldHeight: CGFloat = 40
    private static let buttonHeight: CGFloat = 30
    private static let columnWidth: CGFloat = 300
    #else
    private static let glyphSize: CGFloat = 84
    /// Also where the launch splash lands its mark (`RXSplash`): the dial's hub is half of it.
    static let dialSize: CGFloat = 120
    private static let baseFieldHeight: CGFloat = 50
    private static let buttonHeight: CGFloat = 36
    private static let columnWidth: CGFloat = 340
    #endif

    var body: some View {
        ZStack {
            background
            layout
                #if os(iOS)
                // Over a wallpaper, the words follow the picture: dark over a light one.
                .environment(\.colorScheme, wordsScheme)
                #endif
        }
        .task(id: lockoutUntil) {
            // Re-renders when the wait ends so the field and the button come back.
            guard let until = lockoutUntil else { return }
            try? await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow) + 0.2))
            lockoutRefresh &+= 1
        }
        .onAppear { shown = true }
        .onDisappear { shown = false }
        .task(id: AutoAttempt(presentation: model.biometricAutoPrompt.presentation, ready: ready)) {
            // At most one automatic try per lock presentation (`BiometricAutoPrompt`): this task
            // runs again on every scene phase change (the Face ID sheet causes some), but only a
            // real lock makes a new try due. It waits until this screen has been on screen, active
            // and uncovered, for a moment: run at once, the system prompt rose over the launch
            // screen or the privacy cover before the lock screen was ever seen. The Mac has no
            // launch screen or cover over its window: Touch ID comes first, at once. The password
            // field takes the focus (and the keyboard comes up) only when no biometric check runs.
            // Never while the Mac's screen is asleep or locked (`AppModel.screenAway`): the lock
            // that sleep causes shows this screen while it is still active, and a prompt raised
            // then was never shown and never answered.
            guard ready else { return }
            #if DEBUG && os(iOS)
            if await playDemoVaultDoor() { return }
            #endif
            if model.automaticBiometricAttemptDue, session.canUseBiometrics || watchApproval != nil {
                let settle = model.biometricAutoPrompt.settleDelay
                if settle > .zero {
                    do {
                        try await Task.sleep(for: settle)
                    } catch {
                        return
                    }
                }
                if model.takeAutomaticBiometricAttempt(), session.canUseBiometrics || watchApproval != nil {
                    // Not tied to this task: the prompt makes the scene inactive, which ends this
                    // task, and a cancelled task would dismiss the system sheet (`decrypt`).
                    automaticStarting = true
                    biometricTask = Task { await unlockWithBiometrics(automatic: true) }
                    return
                }
            }
            if session.state == .locked, !biometricCheck, !model.biometricAutoPrompt.promptOnScreen {
                fieldFocused = true
            }
        }
    }

    /// Every platform: the column centered in the window, scrolling only when it does not fit
    /// (iPhone in landscape, large text).
    private var layout: some View {
        GeometryReader { geometry in
            ScrollView {
                column
                    .frame(maxWidth: Self.columnWidth)
                    .padding(.horizontal, 28)
                    .padding(.vertical, compactColumn ? Theme.Space.l : 40)
                    #if os(visionOS)
                    .glassBackgroundEffect()
                    #endif
                    // A little above the middle, where the eye lands first.
                    .padding(.bottom, geometry.size.height > 560 && !compactColumn ? 48 : 0)
                    .frame(maxWidth: .infinity, minHeight: geometry.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
            .scrollIndicators(.hidden)
        }
    }

    /// The accessibility sizes with the password asked: a smaller dial leaves the words under the field
    /// above the keyboard.
    private var compactColumn: Bool { !Platform.isMac && typeSize.isAccessibilitySize && showsPasswordColumn }

    private var column: some View {
        VStack(spacing: 0) {
            #if os(iOS)
            // The vault's dial: it turns, and the screen opens at its center (`RootView`).
            VaultDial(size: compactColumn ? Self.dialSize / 2 : Self.dialSize, refusals: dialRefusals, working: biometricCheck)
            #else
            AppGlyph(size: Self.glyphSize)
            #endif
            Text("lock.unlockOnepass")
                .font(.system(size: titleSize, weight: .semibold))
                .multilineTextAlignment(.center)
                // One line there too: the words under the field stay above the keyboard.
                .lineLimit(compactColumn ? 1 : nil)
                .minimumScaleFactor(compactColumn ? 0.6 : 1)
                .padding(.top, compactColumn ? Theme.Space.s : 20)
                .accessibilityAddTraits(.isHeader)
            if model.accounts.hasSeveralAccounts {
                account
                    .padding(.top, 10)
            }
            if showsPasswordColumn {
                passwordField
                    .padding(.top, 26)
                    .transition(.opacity)
                status
            } else {
                biometricWaiting
                    .padding(.top, 26)
                    .transition(.opacity)
            }
        }
        .animation(.smooth(duration: 0.2), value: showsPasswordColumn)
        .animation(.smooth(duration: 0.2), value: password.isEmpty)
        #if os(macOS)
        .task(id: showsPasswordColumn) {
            // The column appears after Touch ID answered without unlocking: its field takes the
            // focus once it is in the window (asked in the same turn as its insertion, it was lost).
            guard showsPasswordColumn, session.state == .locked, !biometricCheck else { return }
            fieldFocused = false
            try? await Task.sleep(for: .milliseconds(80))
            guard !Task.isCancelled, showsPasswordColumn, session.state == .locked, !biometricCheck else { return }
            fieldFocused = true
        }
        #endif
        .animation(.smooth(duration: 0.2), value: message)
    }

    #if os(iOS)
    private var wallpaper: RXWallpaper.Resolved? {
        rxDesign ? RXWallpaper.resolve(wallpaperID, colorScheme: colorScheme) : nil
    }

    private var wordsScheme: ColorScheme {
        guard let wallpaper else { return colorScheme }
        return wallpaper.isLight ? .light : .dark
    }
    #endif

    @ViewBuilder private var background: some View {
        #if os(iOS)
        if let wallpaper {
            ZStack {
                wallpaper.image
                    .resizable()
                    .scaledToFill()
                    .frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity)
                    // Out of focus, as behind the passcode of the iPhone, then veiled: the words
                    // (`overPicture`) keep 4.5:1 over any picture, snow included.
                    .blur(radius: 40, opaque: true)
                    .clipped()
                (wallpaper.isLight ? Color.white : Color.black)
                    .opacity(0.55)
            }
            .ignoresSafeArea()
            .accessibilityHidden(true)
        } else {
            Color(uiColor: .systemGroupedBackground).ignoresSafeArea()
        }
        #else
        // Mac: the window's translucent glass (`containerBackground`); Vision Pro: the system glass.
        Color.clear
        #endif
    }

    /// This lock screen can take the automatic try now: on screen, in an active scene, and the
    /// Mac's screen neither asleep nor locked.
    private var ready: Bool { shown && scenePhase == .active && !model.screenAway }

    /// Mac: not while Touch ID comes first (`BiometricAutoPrompt.showsPasswordColumn`), unless the
    /// user asked for the password.
    private var showsPasswordColumn: Bool {
        passwordChosen
            || model.lockShowsPasswordColumn(canUseBiometrics: biometrics, checking: automaticStarting, ready: ready)
    }

    /// Where the password column will be: a quiet Touch ID state while the system prompt is due or
    /// up, and the way out of it. The state never stands alone: whatever happens to the prompt, the
    /// password is one click away.
    private var biometricWaiting: some View {
        VStack(spacing: 6) {
            Label {
                Text(verbatim: OnboardingModel.biometryName)
            } icon: {
                Image(systemName: OnboardingModel.biometrySymbol)
            }
            .font(.subheadline)
            .foregroundStyle(quietInk)
            .frame(height: fieldHeight)
            .accessibilityIdentifier("lock.biometricWaiting")
            Button("lock.usePassword") { usePassword() }
                .buttonStyle(.plain)
                .font(overPicture ? .subheadline.weight(.semibold) : .subheadline)
                .foregroundStyle(linkInk)
                .accessibilityIdentifier("lock.usePassword")
        }
    }

    /// "Utiliser le mot de passe": the password column comes now and stays. A biometric check
    /// under way is given up: cancelled, its system sheet goes away; one that never answers (raised
    /// on a screen that was going away) no longer holds the session in `unlocking`, where the field
    /// is disabled.
    private func usePassword() {
        passwordChosen = true
        biometricRun &+= 1
        biometricTask?.cancel()
        biometricTask = nil
        automaticStarting = false
        if biometricCheck {
            biometricCheck = false
            model.biometricPromptEnded()
        }
        if session.state == .unlocking { session.lock(publishPending: false, stampsAccountLock: false) }
        message = nil
        fieldFocused = true
    }

    // MARK: - Account

    /// With several accounts on the device: the one to unlock, in a menu that switches to another
    /// (each keeps its own lock and Secret Key, multi-account spec 2). Alone, it has nothing to say.
    private var account: some View {
        Menu {
            AccountsMenuItems()
        } label: {
            accountCapsule
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityIdentifier("lock.accounts")
    }

    @ViewBuilder private var accountCapsule: some View {
        let profile = model.activeProfile
        let initials = profile.map { $0.isPrimary ? model.initials : model.initials(of: $0) } ?? model.initials
        let name = profile.flatMap { $0.label.isEmpty ? nil : $0.label } ?? model.settings.displayName
        HStack(spacing: 8) {
            // Round, so it sits concentric in the capsule (a squircle poked out of it).
            if let photo = model.profileImage {
                photo
                    .resizable()
                    .scaledToFill()
                    .frame(width: 26, height: 26)
                    .clipShape(Circle())
                    .overlay { Circle().strokeBorder(.white.opacity(0.15), lineWidth: 0.5) }
            } else {
                Circle()
                    .fill(model.accountTint)
                    .frame(width: 26, height: 26)
                    .overlay {
                        if initials.isEmpty {
                            Image(systemName: "person.fill").font(.system(size: 11)).foregroundStyle(.white)
                        } else {
                            Text(verbatim: initials)
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.white)
                        }
                    }
            }
            Group {
                if name.isEmpty {
                    Text("lock.onepassAccount")
                } else {
                    Text(verbatim: name)
                }
            }
            .font(.subheadline.weight(.medium))
            .foregroundStyle(quietInk)
            .lineLimit(1)
            Image(systemName: "chevron.up.chevron.down")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(quietInk)
        }
        .padding(.leading, 3)
        .padding(.trailing, 12)
        .padding(.vertical, 3)
        .background(Capsule().fill(Color.primary.opacity(0.06)))
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(name.isEmpty ? Text("lock.onepassAccount") : Text(verbatim: name))
        .accessibilityIdentifier("lock.account")
    }

    // MARK: - Password

    private var passwordField: some View {
        let shape = RoundedRectangle(cornerRadius: Platform.isMac ? 10 : 14, style: .continuous)
        let ring: Color = message != nil ? .red : (fieldFocused ? Theme.accent : .clear)
        return HStack(spacing: 4) {
            // Emptied as it leaves the screen: iOS never offers to save the master password (ruling X24).
            SecretInputField(
                title: String(localized: "Mot de passe maître"), text: $password, revealed: revealed,
                focused: $fieldFocused, submitGo: true, onSubmit: { Task { await unlockWithPassword() } },
                fontSize: fieldFontSize, identifier: "lock.password")
            .labelsHidden()
            .textFieldStyle(.plain)
            #if os(macOS)
            // The accent ring below replaces the system focus ring.
            .focusEffectDisabled()
            #endif
            .disabled(unlocking || lockedOut)
            .privacySensitive()
            .accessibilityIdentifier("lock.password")
            Button {
                revealed.toggle()
                fieldFocused = true
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .font(.system(size: revealGlyph))
                    .foregroundStyle(.secondary)
                    // 44 pt wide on touch screens (minimum hit area), 32 pt on the Mac.
                    .frame(width: Platform.isMac ? 32 : Theme.RX.Metrics.minTapTarget, height: fieldHeight)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .visionHoverEffect()
            .accessibilityLabel(revealed ? Text("lock.hidePassword") : Text("lock.showPassword"))
            .accessibilityIdentifier("lock.reveal")
            // One trailing slot: Touch ID (Face ID, Optic ID) while the field is empty, the
            // arrow once something is typed. Everything lives in the one field.
            if biometrics, password.isEmpty {
                Divider().frame(height: Platform.isMac ? 18 : 22).padding(.horizontal, 2)
                fieldBiometricButton
            } else {
                unlockButton
            }
        }
        .padding(.leading, 14)
        .padding(.trailing, 6)
        .frame(height: fieldHeight)
        .background {
            #if os(iOS)
            shape.fill(Color(uiColor: .secondarySystemGroupedBackground))
            #elseif os(visionOS)
            shape.fill(.fill.tertiary)
            #else
            shape.fill(.background.opacity(0.8))
            #endif
        }
        .overlay {
            shape.strokeBorder(Color.primary.opacity(ring == .clear ? 0.14 : 0), lineWidth: 1)
        }
        .overlay {
            // Focus (accent) or error (red) ring, drawn just outside the field.
            RoundedRectangle(cornerRadius: (Platform.isMac ? 10 : 14) + 3, style: .continuous)
                .strokeBorder(ring.opacity(0.35), lineWidth: 3.5)
                .padding(-3.5)
                .allowsHitTesting(false)
        }
        .overlay {
            shape.strokeBorder(ring, lineWidth: ring == .clear ? 0 : 1)
                .allowsHitTesting(false)
        }
        .modifier(Shake(amount: reduceMotion ? 0 : 7, animatableData: CGFloat(refusals)))
        .animation(.smooth(duration: 0.15), value: fieldFocused)
    }

    @ViewBuilder private var status: some View {
        if session.passwordChangedElsewhere, message == nil {
            Text("lock.masterPasswordChangedOn")
                .font(.footnote)
                .foregroundStyle(quietInk)
                .multilineTextAlignment(.center)
                .padding(.top, 8)
                .accessibilityIdentifier("lock.passwordChangedElsewhere")
        }
        if message == nil, model.biometricOfferDue {
            // Face ID is not set up on this device yet: it needs one password unlock first.
            Label(
                "Déverrouille une fois avec ton mot de passe : Cleon te proposera \(OnboardingModel.biometryName).",
                systemImage: "faceid")
                .font(.footnote)
                .foregroundStyle(quietInk)
                .multilineTextAlignment(.center)
                .padding(.top, 10)
                .accessibilityIdentifier("lock.biometricsHint")
        }
        if let message {
            Text(message)
                .font(.footnote)
                .foregroundStyle(errorInk)
                .multilineTextAlignment(.center)
                .padding(.top, 8)
                .transition(.opacity)
                .accessibilityIdentifier("lock.error")
        }
        // Sharing plan 4: recovery with the organizer's help. Shown once this device has its keys
        // (device keys plan); until then the flow cannot start.
        if model.deviceKeys != nil {
            Button { recovering = true } label: {
                Text("recovery.lost")
                    .font(overPicture ? .footnote.weight(.semibold) : .footnote)
                    .foregroundStyle(linkInk)
                    .multilineTextAlignment(.center)
                    // The whole 44 pt line answers on a touch screen.
                    .frame(minHeight: Platform.isMac ? nil : Theme.RX.Metrics.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.top, Platform.isMac ? 10 : 0)
            .accessibilityIdentifier("lock.recoverWithHelp")
            .sheet(isPresented: $recovering) { RecoverWithHelpView() }
        }
        if let until = lockoutUntil {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(0, Int(until.timeIntervalSince(context.date).rounded(.up)))
                Text(remaining > 0
                     ? String(localized: "lock.tooManyAttemptsTry \(Self.duration(remaining))")
                     : String(localized: "lock.canTryAgain"))
                    .font(.footnote)
                    .foregroundStyle(quietInk)
                    .multilineTextAlignment(.center)
            }
            .padding(.top, 8)
        }
    }

    // MARK: - Actions

    /// Touch ID inside the field, after a thin divider; its help text says when the password is due.
    private var fieldBiometricButton: some View {
        Button {
            Task { await unlockWithBiometrics(automatic: false) }
        } label: {
            Group {
                if unlocking {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: OnboardingModel.biometrySymbol)
                        .font(.system(size: biometricGlyph, weight: .regular))
                        .foregroundStyle(Theme.controlTint)
                }
            }
            .frame(width: Platform.isMac ? 32 : 40, height: fieldHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .visionHoverEffect()
        .disabled(unlocking)
        .help(passwordDueText ?? String(localized: "Déverrouiller avec \(OnboardingModel.biometryName)"))
        .accessibilityLabel(Text("Déverrouiller avec \(OnboardingModel.biometryName)"))
        .accessibilityIdentifier("lock.biometrics")
    }

    private var passwordDueText: String? {
        guard let days = daysUntilPassword else { return nil }
        return days <= 1
            ? String(localized: "lock.masterPasswordRequiredAgain")
            : String(localized: "lock.masterPasswordRequiredAgain \(days)")
    }

    /// The arrow at the end of the field: dim until something is typed, a spinner while unlocking.
    private var unlockButton: some View {
        let ready = !password.isEmpty && !unlocking && !lockedOut
        return Button {
            Task { await unlockWithPassword() }
        } label: {
            Group {
                if unlocking {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "arrow.right.circle.fill")
                        .font(.system(size: arrowGlyph))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(ready ? AnyShapeStyle(Theme.controlTint) : AnyShapeStyle(.tertiary))
                }
            }
            .frame(width: Platform.isMac ? 30 : 40, height: fieldHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .visionHoverEffect()
        .keyboardShortcut(.defaultAction)
        .disabled(!ready)
        .animation(.smooth(duration: 0.15), value: ready)
        .accessibilityLabel(Text("common.unlock"))
        .accessibilityIdentifier("lock.unlock")
    }

    // MARK: - State

    private var lockoutUntil: Date? {
        _ = lockoutRefresh
        guard let until = model.settings.lockoutUntil, until > Date() else { return nil }
        return until
    }

    private var lockedOut: Bool { lockoutUntil != nil }

    /// Only shown when biometric unlock is on: the date the password is asked again.
    private var daysUntilPassword: Int? {
        guard session.canUseBiometrics, let accountID = model.settings.accountID,
            let due = session.environment.biometrics.passwordDueDate(accountID: accountID),
            due > Date()
        else { return nil }
        return max(1, Int((due.timeIntervalSinceNow / 86400).rounded(.up)))
    }

    private static func duration(_ seconds: Int) -> String {
        seconds < 60 ? "\(seconds) s" : "\(seconds / 60) min \(String(format: "%02d", seconds % 60)) s"
    }

    // MARK: - Unlock

    /// The password is passed as typed, never trimmed (the core normalizes it). The field is emptied
    /// on submission, before the check runs, so the view state never outlives it (success or not);
    /// the password goes into a wipeable buffer at once and crosses the FFI as bytes (the field's own
    /// `String` cannot be wiped, R5). After the first password unlock where biometrics could be on,
    /// the app offers them once (`AppModel`): the offer keeps its own wipeable copy until answered.
    /// The offer is decided after the unlock: when the session enrolled again on its own (biometrics
    /// wanted, enrollment dropped by a reboot or the 14 days), nothing is asked.
    private func unlockWithPassword() async {
        guard !password.isEmpty, !unlocking, !lockedOut else { return }
        message = nil
        let typed = SecretBytes(utf8: password)
        password = ""
        // The keyboard leaves with the submission. Left on, the field (disabled while unlocking)
        // took the keyboard back once enabled again, under the vault door: the panels parted
        // with it up and it stayed over the vault. A refusal gives the focus back below.
        fieldFocused = false
        defer { typed.wipe() }
        do {
            try await session.unlock(password: typed)
            if model.biometricOfferDue {
                model.offerBiometrics(password: typed.withUnsafeBytes { SecretBytes(copying: $0) })
            }
        } catch {
            let failure = VaultError(error)
            switch failure {
            case .wrongPassword:
                // The attempts left before the unlock waits; at none, the wait message takes over.
                let left = VaultSession.lockoutThreshold - model.settings.failedUnlocks
                message = left > 0
                    ? String(localized: "lock.wrongPasswordLeft \(left)")
                    : String(localized: "lock.incorrectPassword")
                withAnimation(.linear(duration: 0.42)) { refusals += 1 }
            case .guardWrongPassword:
                // Guarded Kit: the realms counted the attempt; their count is the one that matters.
                message = failure.localizedMessage
                withAnimation(.linear(duration: 0.42)) { refusals += 1 }
            case .lockedOut:
                message = nil
            default:
                message = failure.localizedMessage
            }
            fieldFocused = true
        }
    }

    /// Any refusal (cancel, reboot, 14 days, biometry change) leaves the password field. Nothing
    /// asks again on its own after this (`BiometricAutoPrompt.promptStarted`). The dial is worked for
    /// the whole check (the system prompt, then the vault opening): on success it hands over to the
    /// door's quarter turn where it stands, so nothing pauses between the two.
    private func unlockWithBiometrics(automatic: Bool) async {
        defer { if automatic { automaticStarting = false } }
        // The automatic try asks the Watch first (OP-42); a tap on Face ID or Touch ID skips it.
        if automatic {
            if await askWatchFirst() { return }
        } else {
            watchApproval?.cancel()
        }
        guard session.canUseBiometrics, !unlocking, !biometricCheck else {
            if automatic, !biometricCheck { fieldFocused = true }
            return
        }
        message = nil
        fieldFocused = false
        biometricCheck = true
        biometricRun &+= 1
        let run = biometricRun
        model.biometricPromptStarted(automatic: automatic)
        do {
            try await session.unlockWithBiometrics()
            // Given up for the password meanwhile: that already put the screen back.
            guard run == biometricRun else { return }
            biometricCheck = false
            model.biometricPromptEnded()
        } catch {
            guard run == biometricRun else { return }
            biometricCheck = false
            model.biometricPromptEnded()
            withAnimation(.linear(duration: 0.5)) { dialRefusals += 1 }
            fieldFocused = true
        }
    }
}

extension LockView {
    /// One tap on the Watch unlocks. A decline, no answer in 60 s or any error says why and falls
    /// back to Face ID, Touch ID or the password. Returns whether the vault is now open.
    fileprivate func askWatchFirst() async -> Bool {
        guard let approval = watchApproval, !unlocking, !watchWaiting else { return false }
        watchWaiting = true
        message = String(localized: "lock.approveOnWatch")
        defer { watchWaiting = false }
        do {
            try await approval.unlock(device: VaultSession.currentDeviceName())
            message = nil
            return true
        } catch {
            message = session.state == .unlocked ? nil : VaultError(error).localizedMessage
            return session.state == .unlocked
        }
    }
}

/// What the automatic try waits on: a new lock presentation, or the screen becoming visible and
/// active.
private struct AutoAttempt: Hashable {
    let presentation: UInt64
    let ready: Bool
}

#if DEBUG && os(iOS)
extension LockView {
    /// `-OnePassDemoVaultPassage YES` (captures, demo data): a staged refusal (the dial's jiggle
    /// only, no session call), then a real biometric unlock through the session, which opens the
    /// vault door. Returns whether it played.
    private func playDemoVaultDoor() async -> Bool {
        guard UserDefaults.standard.bool(forKey: "OnePassDemoVaultPassage"), DemoData.requested else {
            return false
        }
        try? await Task.sleep(for: .seconds(1.2))
        withAnimation(.linear(duration: 0.5)) { dialRefusals += 1 }
        try? await Task.sleep(for: .seconds(1.4))
        await unlockWithBiometrics(automatic: false)
        return true
    }
}
#endif

/// Horizontal shake, three swings per refusal.
private struct Shake: GeometryEffect {
    var amount: CGFloat
    var animatableData: CGFloat

    func effectValue(size: CGSize) -> ProjectionTransform {
        ProjectionTransform(CGAffineTransform(translationX: amount * sin(animatableData * .pi * 6), y: 0))
    }
}
