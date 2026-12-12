#if os(iOS)
import DesignKit
import SwiftUI
import UniformTypeIdentifiers
import VaultKit

// MARK: - Shared pieces

/// The look of the v2 steps: the RX tokens of DesignKit (page and card grounds, accent, hues).
enum PersonalLook {
    typealias RX = Theme.RX
    static var card: Color { RX.Palette.cardBackground.color }
    static var page: Color { RX.Palette.pageBackground.color }
    static var accent: Color { Theme.accent }
    static var accentSoft: Color { RX.Palette.accentSoft.color }
    static var positive: Color { RX.Palette.positive.color }
    static let tile = RX.Radius.tile
    static let cardRadius = RX.Radius.card

    /// The gauge colors of the mockup (`--g-*`), the score's tint.
    static func gauge(_ score: Int) -> Color {
        switch score {
        case ..<40: Color(red: 1, green: 0.231, blue: 0.188)
        case ..<60: Color(red: 1, green: 0.584, blue: 0)
        case ..<80: Color(red: 1, green: 0.8, blue: 0)
        default: Color(red: 0.204, green: 0.78, blue: 0.349)
        }
    }

    /// The springs of the mockup: `spring(duration:bounce:)` as sampled there.
    static let smooth = Animation.spring(duration: 0.35, bounce: 0)
    static let snappy = Animation.spring(duration: 0.25, bounce: 0.15)
    static let bouncy = Animation.spring(duration: 0.45, bounce: 0.3)
}

/// Staggered entry: each child rises 18 pt out of a light blur, 55 ms after the previous one.
/// Reduce Motion: a plain fade.
private struct PersonalEntrance: ViewModifier {
    let index: Int
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = false

    func body(content: Content) -> some View {
        content
            .opacity(shown ? 1 : 0)
            .offset(y: shown || reduceMotion ? 0 : 18)
            .blur(radius: shown || reduceMotion ? 0 : 6)
            .onAppear {
                let animation: Animation = reduceMotion
                    ? .easeOut(duration: 0.2)
                    : .spring(duration: 0.53, bounce: 0).delay(0.09 + Double(index) * 0.055)
                withAnimation(animation) { shown = true }
            }
    }
}

extension View {
    func personalEntrance(_ index: Int) -> some View { modifier(PersonalEntrance(index: index)) }
}

/// The step title of the mockup (32 pt bold, tight), scaled with Dynamic Type.
struct PersonalTitle: View {
    let text: Text
    init(_ text: Text) { self.text = text }

    var body: some View {
        text
            .font(.largeTitle.bold())
            .tracking(-0.6)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 24)
            .accessibilityAddTraits(.isHeader)
            .personalEntrance(0)
    }
}

/// A colored rounded square with a white symbol (the option tiles of the mockup).
struct PersonalTile: View {
    let symbol: String
    let color: Color
    var size: CGFloat = 36

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
            .fill(color.gradient)
            .frame(width: size, height: size)
            .overlay {
                Image(systemName: symbol)
                    .font(.system(size: size * 0.5, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .accessibilityHidden(true)
    }
}

/// The check circle of a choice: an outline, then the accent with a check that springs in.
struct PersonalCheck: View {
    let on: Bool
    var radio = false

    var body: some View {
        ZStack {
            Circle().strokeBorder(Color.secondary.opacity(on ? 0 : 0.45), lineWidth: 2)
            if radio {
                Circle().strokeBorder(PersonalLook.accent, lineWidth: on ? 7 : 0)
            } else {
                Circle().fill(PersonalLook.accent).opacity(on ? 1 : 0)
                Image(systemName: "checkmark")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(.white)
                    .scaleEffect(on ? 1 : 0.01)
            }
        }
        .frame(width: 24, height: 24)
        .animation(PersonalLook.bouncy, value: on)
        .accessibilityHidden(true)
    }
}

/// The small win a choice unlocks ("1 geste", "Watchtower"): springs in when chosen.
struct PersonalWin: View {
    let text: Text

    var body: some View {
        text
            .font(.footnote.weight(.semibold))
            .foregroundStyle(PersonalLook.accent)
            .lineLimit(1)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(PersonalLook.accentSoft, in: Capsule())
            .transition(.scale(scale: 0.6).combined(with: .opacity))
    }
}

// MARK: - Bienvenue

/// The v2 welcome: the mark, "Tous tes mots de passe, remplis pour toi" and a card that fills a
/// password by itself (GitHub, Netflix, Amazon in a loop). Its buttons are the bottom bar's:
/// "Commencer" and "J'ai déjà un coffre".
struct HeroWelcomeStep: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        VStack(spacing: 28) {
            Spacer(minLength: 12)
            AppGlyph(size: 64)
                .personalEntrance(0)
            Text("onboarding.v2.welcome.title")
                .font(.system(size: 34, weight: .bold))
                .tracking(-1)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
                .personalEntrance(1)
            AutoFillHeroCard()
                .personalEntrance(2)
            if model.lookingInICloudFirst {
                ProgressView().accessibilityIdentifier("onboarding.lookingInICloud")
            }
            Spacer(minLength: 12)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .confirmationDialog("onboarding.v2.haveVault", isPresented: $model.showExistingChoices, titleVisibility: .hidden) {
            Button("onboarding.welcome.restore") { model.choose(.restore) }
            Button("onboarding.welcome.pair") { model.choose(.pair) }
            Button("onboarding.welcome.sharedDevice") { model.chooseSharedDevice() }
        }
    }
}

/// The 3-second card: a site, its password field, the Cleon key; the dots fill in and the key
/// turns into "Rempli". Reduce Motion: one filled card, no loop.
private struct AutoFillHeroCard: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var site = 0
    @State private var dots = 0
    @State private var filled = false
    @State private var press = false

    private static let sites: [(name: String, letter: String, color: Color)] = [
        ("GitHub", "G", Color(red: 0.094, green: 0.09, blue: 0.09)),
        ("Netflix", "N", Color(red: 0.898, green: 0.035, blue: 0.078)),
        ("Amazon", "A", Color(red: 1, green: 0.6, blue: 0)),
    ]

    var body: some View {
        let current = Self.sites[site % Self.sites.count]
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(current.color)
                    .frame(width: 30, height: 30)
                    .overlay { Text(verbatim: current.letter).font(.system(size: 15, weight: .bold)).foregroundStyle(.white) }
                Text(verbatim: current.name)
                    .font(.system(size: 16, weight: .semibold))
                    .contentTransition(.numericText())
            }
            HStack {
                Text("onboarding.v2.welcome.password")
                    .foregroundStyle(.secondary)
                Spacer()
                Text(verbatim: String(repeating: "•", count: dots))
                    .fontWeight(.bold)
                    .tracking(2)
                    .contentTransition(.identity)
            }
            .font(.system(size: 15))
            .padding(.horizontal, 14)
            .frame(height: 46)
            .background(PersonalLook.page, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            ZStack {
                Label { Text(verbatim: "Cléon") } icon: { Image(systemName: "key.fill") }
                    .foregroundStyle(PersonalLook.accent)
                    .opacity(filled ? 0 : 1)
                    .scaleEffect(filled ? 0.8 : 1)
                    .blur(radius: filled ? 5 : 0)
                Label("onboarding.v2.welcome.filled", systemImage: "checkmark")
                    .foregroundStyle(PersonalLook.positive)
                    .opacity(filled ? 1 : 0)
                    .scaleEffect(filled ? 1 : 0.8)
                    .blur(radius: filled ? 0 : 5)
            }
            .font(.system(size: 15, weight: .semibold))
            .frame(maxWidth: .infinity)
            .frame(height: 42)
            .background(
                (filled ? PersonalLook.positive.opacity(0.14) : PersonalLook.accentSoft),
                in: Capsule())
            .scaleEffect(press ? 0.95 : 1)
        }
        .padding(16)
        .frame(width: 300)
        .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.cardRadius, style: .continuous))
        .shadow(color: Color(red: 0.106, green: 0.102, blue: 0.29).opacity(0.18), radius: 20, y: 18)
        .animation(PersonalLook.bouncy, value: filled)
        .animation(PersonalLook.snappy, value: press)
        .animation(PersonalLook.smooth, value: site)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("onboarding.v2.welcome.cardLabel"))
        .task { await loop() }
    }

    private func loop() async {
        if reduceMotion {
            dots = 10
            filled = true
            return
        }
        try? await Task.sleep(for: .milliseconds(700))
        while !Task.isCancelled {
            dots = 0
            filled = false
            try? await Task.sleep(for: .milliseconds(700))
            press = true
            try? await Task.sleep(for: .milliseconds(120))
            press = false
            for count in 1...10 {
                dots = count
                try? await Task.sleep(for: .milliseconds(32))
            }
            filled = true
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            site += 1
        }
    }
}

// MARK: - Prénom

/// "Comment tu t'appelles ?": the avatar's initial follows the typing. The name comes back on the
/// plan, the envelope, the letter.
struct NameStep: View {
    @Bindable var model: OnboardingModel
    @FocusState private var focused: Bool

    private var initial: String {
        model.personal.answers.firstName.first.map { String($0).uppercased() } ?? "?"
    }

    var body: some View {
        PersonalTitle(Text("onboarding.v2.name.title"))
        Circle()
            .fill(LinearGradient(
                colors: [Color(red: 0.557, green: 0.549, blue: 0.961), PersonalLook.accent,
                         Color(red: 0.247, green: 0.239, blue: 0.722)],
                startPoint: .topLeading, endPoint: .bottomTrailing))
            .frame(width: 104, height: 104)
            .overlay {
                Text(verbatim: initial)
                    .font(.system(size: 44, weight: .bold))
                    .foregroundStyle(.white)
                    .contentTransition(.numericText())
            }
            .shadow(color: PersonalLook.accent.opacity(0.45), radius: 18, y: 12)
            .frame(maxWidth: .infinity)
            .padding(.top, 16)
            .animation(PersonalLook.bouncy, value: initial)
            .accessibilityHidden(true)
            .personalEntrance(1)
        TextField(text: Bindable(model.personal).answers.name, prompt: Text("onboarding.v2.name.placeholder")) {
            Text("onboarding.v2.name.placeholder")
        }
        .textContentType(.givenName)
        .textInputAutocapitalization(.words)
        .autocorrectionDisabled()
        .submitLabel(.next)
        .focused($focused)
        .onSubmit { Task { await model.primary() } }
        .font(.system(size: 17))
        .padding(.horizontal, 16)
        .frame(height: 58)
        .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                .strokeBorder(PersonalLook.accent, lineWidth: focused ? 2 : 0)
        }
        .padding(.top, 16)
        .accessibilityIdentifier("onboarding.v2.name")
        .personalEntrance(2)
        .onAppear { focused = true }
    }
}

// MARK: - Questions

/// One choice of a question: its words, symbol, tile color and the small win it unlocks.
struct PersonalOption: Identifiable {
    let id: String
    let label: LocalizedStringKey
    let symbol: String
    let color: Color
    var win: LocalizedStringKey?
}

/// The four multi-select questions and the reuse habit (single choice), as rows; the devices as a
/// two-column grid. Every choice gives a selection tick.
struct QuestionStep: View {
    @Bindable var model: OnboardingModel
    @State private var tick = 0
    private typealias Hue = Theme.RX.Hue

    var body: some View {
        PersonalTitle(title)
        if model.step == .askDevices {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(Array(options.enumerated()), id: \.element.id) { index, option in
                    gridOption(option).personalEntrance(index + 1)
                }
            }
            .padding(.top, 6)
        } else {
            VStack(spacing: 10) {
                ForEach(Array(options.enumerated()), id: \.element.id) { index, option in
                    rowOption(option).personalEntrance(index + 1)
                }
            }
            .padding(.top, 6)
        }
        Color.clear.frame(height: 0)
            .sensoryFeedback(.selection, trigger: tick)
    }

    private var title: Text {
        switch model.step {
        case .askSources: Text("onboarding.v2.q.sources")
        case .askGoals: Text("onboarding.v2.q.goals")
        case .askReuse: Text("onboarding.v2.q.reuse")
        case .askDevices: Text("onboarding.v2.q.devices")
        default: Text("onboarding.v2.q.people")
        }
    }

    private var options: [PersonalOption] {
        switch model.step {
        case .askSources: [
            PersonalOption(id: "apple", label: "onboarding.v2.source.apple", symbol: "key.fill", color: Hue.blue, win: "onboarding.v2.win.oneGesture"),
            PersonalOption(id: "manager", label: "onboarding.v2.source.manager", symbol: "lock.fill", color: Hue.indigo, win: "onboarding.v2.win.oneGesture"),
            PersonalOption(id: "browser", label: "onboarding.v2.source.browser", symbol: "globe", color: Hue.teal, win: "onboarding.v2.win.oneGesture"),
            PersonalOption(id: "head", label: "onboarding.v2.source.head", symbol: "lightbulb.fill", color: Hue.orange),
            PersonalOption(id: "paper", label: "onboarding.v2.source.paper", symbol: "doc.text.fill", color: Hue.slate),
        ]
        case .askGoals: [
            PersonalOption(id: "remember", label: "onboarding.v2.goal.remember", symbol: "bolt.fill", color: Hue.violet, win: "onboarding.v2.win.autofill"),
            PersonalOption(id: "exposed", label: "onboarding.v2.goal.exposed", symbol: "shield.fill", color: Hue.green, win: "onboarding.v2.win.watchtower"),
            PersonalOption(id: "codes", label: "onboarding.v2.goal.codes", symbol: "clock.fill", color: Hue.blue, win: "onboarding.v2.win.builtIn"),
            PersonalOption(id: "share", label: "onboarding.v2.goal.share", symbol: "person.2.fill", color: Hue.pink, win: "onboarding.v2.win.encrypted"),
            PersonalOption(id: "travel", label: "onboarding.v2.goal.travel", symbol: "airplane", color: Hue.teal, win: "onboarding.v2.win.travel"),
        ]
        case .askReuse: [
            PersonalOption(id: "often", label: "onboarding.v2.reuse.often", symbol: "key.fill", color: PersonalLook.gauge(50)),
            PersonalOption(id: "sometimes", label: "onboarding.v2.reuse.sometimes", symbol: "key.fill", color: PersonalLook.gauge(70)),
            PersonalOption(id: "never", label: "onboarding.v2.reuse.never", symbol: "checkmark.shield.fill", color: PersonalLook.gauge(90)),
            PersonalOption(id: "unknown", label: "onboarding.v2.reuse.unknown", symbol: "lightbulb.fill", color: Hue.slate),
        ]
        case .askDevices: [
            PersonalOption(id: "iphone", label: "onboarding.v2.device.iphone", symbol: "iphone", color: .clear, win: "onboarding.v2.win.thisOne"),
            PersonalOption(id: "mac", label: "onboarding.v2.device.mac", symbol: "laptopcomputer", color: .clear, win: "onboarding.v2.win.sync"),
            PersonalOption(id: "ipad", label: "onboarding.v2.device.ipad", symbol: "ipad", color: .clear, win: "onboarding.v2.win.sync"),
            PersonalOption(id: "watch", label: "onboarding.v2.device.watch", symbol: "applewatch", color: .clear, win: "onboarding.v2.win.wrist"),
            PersonalOption(id: "windows", label: "onboarding.v2.device.windows", symbol: "pc", color: .clear, win: "onboarding.v2.win.sync"),
            PersonalOption(id: "android", label: "onboarding.v2.device.android", symbol: "smartphone", color: .clear, win: "onboarding.v2.win.sync"),
        ]
        default: [
            PersonalOption(id: "solo", label: "onboarding.v2.people.solo", symbol: "person.fill", color: Hue.slate),
            PersonalOption(id: "couple", label: "onboarding.v2.people.couple", symbol: "person.2.fill", color: Hue.pink, win: "onboarding.v2.win.sharedVault"),
            PersonalOption(id: "family", label: "onboarding.v2.people.family", symbol: "house.fill", color: Hue.orange, win: "onboarding.v2.win.family"),
            PersonalOption(id: "team", label: "onboarding.v2.people.team", symbol: "briefcase.fill", color: Hue.indigo, win: "onboarding.v2.win.organisation"),
        ]
        }
    }

    private func isOn(_ id: String) -> Bool {
        let a = model.personal.answers
        switch model.step {
        case .askSources: return a.sources.contains { $0.rawValue == id }
        case .askGoals: return a.goals.contains { $0.rawValue == id }
        case .askReuse: return a.reuse?.rawValue == id
        case .askDevices: return a.devices.contains { $0.rawValue == id }
        default: return a.people.contains { $0.rawValue == id }
        }
    }

    private func toggle(_ id: String) {
        var a = model.personal.answers
        switch model.step {
        case .askSources: if let v = OnboardingAnswers.Source(rawValue: id) { a.toggle(v) }
        case .askGoals: if let v = OnboardingAnswers.Goal(rawValue: id) { a.toggle(v) }
        case .askReuse: a.reuse = OnboardingAnswers.Reuse(rawValue: id)
        case .askDevices: if let v = OnboardingAnswers.Device(rawValue: id) { a.toggle(v) }
        default: if let v = OnboardingAnswers.People(rawValue: id) { a.toggle(v) }
        }
        withAnimation(PersonalLook.snappy) { model.personal.answers = a }
        tick &+= 1
    }

    private func rowOption(_ option: PersonalOption) -> some View {
        let on = isOn(option.id)
        return Button { toggle(option.id) } label: {
            HStack(spacing: 14) {
                PersonalTile(symbol: option.symbol, color: option.color)
                Text(option.label)
                    .font(.system(size: 17, weight: .medium))
                    .tracking(-0.2)
                    .foregroundStyle(.primary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if on, let win = option.win { PersonalWin(text: Text(win)) }
                PersonalCheck(on: on, radio: model.step == .askReuse)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .frame(minHeight: 62)
            .background {
                RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                    .fill(PersonalLook.card)
                    .overlay(RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                        .fill(PersonalLook.accent.opacity(on ? 0.04 : 0)))
            }
            .overlay {
                RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                    .strokeBorder(PersonalLook.accent, lineWidth: on ? 2 : 0)
            }
            .contentShape(RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
        }
        .buttonStyle(PressableButtonStyle(scale: 0.98))
        .animation(PersonalLook.snappy, value: on)
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityIdentifier("onboarding.v2.option.\(option.id)")
    }

    private func gridOption(_ option: PersonalOption) -> some View {
        let on = isOn(option.id)
        return Button { toggle(option.id) } label: {
            VStack(alignment: .leading) {
                Image(systemName: option.symbol)
                    .font(.system(size: 26, weight: .regular))
                    .foregroundStyle(on ? PersonalLook.accent : .secondary)
                    .frame(height: 30)
                Spacer(minLength: 8)
                Text(option.label)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(2)
                    .minimumScaleFactor(0.8)
                    .multilineTextAlignment(.leading)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .frame(height: 104)
            .overlay(alignment: .topTrailing) { PersonalCheck(on: on).padding(12) }
            .overlay(alignment: .bottomTrailing) {
                if on, let win = option.win {
                    Text(win)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(PersonalLook.accent)
                        .lineLimit(1)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(PersonalLook.accentSoft, in: Capsule())
                        .padding(12)
                        .transition(.scale(scale: 0.6).combined(with: .opacity))
                }
            }
            .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                    .strokeBorder(PersonalLook.accent, lineWidth: on ? 2 : 0)
            }
            .contentShape(RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
        }
        .buttonStyle(PressableButtonStyle(scale: 0.97))
        .animation(PersonalLook.snappy, value: on)
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityIdentifier("onboarding.v2.option.\(option.id)")
    }
}

// MARK: - Import

/// Import in one gesture, before the vault: the sources the answers put first, "Importer" opens
/// the export (Credential Exchange arrives through the system, a file through the picker), the
/// items are counted, then "Protéger mes N éléments" leads to the master password.
struct ImportItemsStep: View {
    @Bindable var model: OnboardingModel
    @State private var tick = 0

    private var personal: PersonalizeState { model.personal }

    var body: some View {
        if personal.hasImport {
            ImportCountView(count: personal.itemCount, source: personal.selectedSource?.name ?? "")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .transition(.opacity)
        } else {
            PersonalTitle(Text("onboarding.v2.import.title"))
            VStack(spacing: 10) {
                ForEach(Array(personal.sources().enumerated()), id: \.element.id) { index, source in
                    sourceRow(source).personalEntrance(index + 1)
                }
            }
            .padding(.top, 6)
            .disabled(personal.importPhase == .reading)
            if let source = personal.selectedSource, !source.hint.isEmpty {
                Text(verbatim: source.hint)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .id(source.id)
                    .transition(.opacity)
            }
            if personal.importPhase == .reading {
                ProgressView().frame(maxWidth: .infinity)
            }
            if case .failed(let message) = personal.importPhase {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("onboarding.v2.import.error")
            }
        }
        Color.clear.frame(height: 0)
            .sensoryFeedback(.selection, trigger: tick)
            .sensoryFeedback(.success, trigger: personal.itemCount) { _, n in n > 0 }
            .fileImporter(
                isPresented: Bindable(model.personal).picking,
                allowedContentTypes: [.commaSeparatedText, .json, .zip, .data, .xml],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    Task { await personal.read(url) }
                }
            }
            #if DEBUG
            .onChange(of: personal.picking) { _, picking in
                // Demo data: the fictional export is read without the picker.
                guard picking, personal.selectedSource?.id == OnboardingDemoExport.source.id else { return }
                personal.picking = false
                Task { await personal.readDemoExport() }
            }
            #endif
    }

    private func sourceRow(_ source: ImportSource) -> some View {
        let on = personal.selectedSource?.id == source.id
        return Button {
            withAnimation(PersonalLook.snappy) { model.personal.sourceID = source.id }
            tick &+= 1
        } label: {
            HStack(spacing: 14) {
                ImportSourceGlyph(source: source, size: 36)
                Text(verbatim: source.name)
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                PersonalCheck(on: on, radio: true)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .frame(minHeight: 62)
            .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous)
                    .strokeBorder(PersonalLook.accent, lineWidth: on ? 2 : 0)
            }
            .contentShape(RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
        }
        .buttonStyle(PressableButtonStyle(scale: 0.98))
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityIdentifier("onboarding.v2.source.\(source.id)")
    }
}

/// The count of the export, rolling up while colored tiles rain into a grid.
private struct ImportCountView: View {
    let count: Int
    let source: String
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = 0
    @State private var landed = false

    private static let tiles: [Color] = [
        Theme.RX.Hue.indigo, Theme.RX.Hue.red, Theme.RX.Hue.orange, Theme.RX.Hue.green, Theme.RX.Hue.violet,
        Theme.RX.Hue.blue, Theme.RX.Hue.teal, Theme.RX.Hue.pink, Theme.RX.Hue.slate, Theme.accent,
    ]

    var body: some View {
        VStack(spacing: 8) {
            Spacer()
            Text(shown, format: .number)
                .font(.system(size: 72, weight: .bold))
                .tracking(-2)
                .monospacedDigit()
                .contentTransition(.numericText(value: Double(shown)))
                .accessibilityIdentifier("onboarding.v2.import.count")
            Text(verbatim: source)
                .font(.system(size: 17))
                .foregroundStyle(.secondary)
            ZStack {
                ForEach(Array(Self.tiles.enumerated()), id: \.offset) { index, color in
                    let dx = CGFloat(index % 5 - 2) * 46
                    let dy: CGFloat = index < 5 ? 0 : 46
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(color.gradient)
                        .frame(width: 36, height: 36)
                        .overlay { Image(systemName: "key.fill").font(.system(size: 15, weight: .semibold)).foregroundStyle(.white) }
                        .offset(x: landed ? dx : 0, y: landed ? dy : -40)
                        .scaleEffect(landed ? 1 : 0.4)
                        .opacity(landed ? 1 : 0)
                        .animation(reduceMotion ? nil : PersonalLook.bouncy.delay(Double(index) * 0.11), value: landed)
                }
            }
            .frame(width: 260, height: 120, alignment: .top)
            .padding(.top, 22)
            .accessibilityHidden(true)
            Spacer()
        }
        .task {
            landed = true
            guard !reduceMotion else {
                shown = count
                return
            }
            let frames = 30
            for frame in 1...frames {
                let k = Double(frame) / Double(frames)
                withAnimation(.snappy(duration: 0.12)) { shown = Int((1 - pow(1 - k, 3)) * Double(count)) }
                try? await Task.sleep(for: .milliseconds(50))
            }
            shown = count
        }
    }
}

// MARK: - Mot de passe maître

/// The v2 master password title: "Mot de passe maître", the one-line consequence, and how many
/// items wait for the vault.
struct PersonalPasswordHeader: View {
    let model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            PersonalTitle(Text("Mot de passe maître"))
            if model.personal.hasImport {
                Label("onboarding.v2.password.toProtect \(model.personal.itemCount)", systemImage: "lock.fill")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(PersonalLook.accent)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(PersonalLook.accentSoft, in: Capsule())
                    .personalEntrance(1)
                    .accessibilityIdentifier("onboarding.v2.password.count")
            }
            if !model.personal.vaultCreated {
                Text("Le seul à retenir. Personne ne peut le récupérer pour toi.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .personalEntrance(2)
            }
        }
    }
}

/// The vault exists: what is set, one row each, landing one after the other; Face ID (Touch ID)
/// and AutoFill have their "Activer" here (the classic flow's last screen).
struct VaultReadyRows: View {
    let model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = false

    var body: some View {
        VStack(spacing: 10) {
            row(index: 0, symbol: "checkmark", tint: PersonalLook.gauge(90), label: Text("onboarding.v2.vault.created"),
                trailing: model.personal.importedCount > 0 ? Text("onboarding.v2.import.items \(model.personal.importedCount)") : nil)
                .accessibilityIdentifier("onboarding.v2.vault.created")
            if model.kitBackedUpInICloud {
                row(index: 1, symbol: "checkmark", tint: PersonalLook.gauge(90), label: Text(verbatim: "Secret Key"),
                    trailing: Text("onboarding.v2.vault.iCloudKeychain"))
            }
            if model.biometricsOffered {
                actionRow(
                    index: 2, symbol: OnboardingModel.biometrySymbol, label: Text(verbatim: model.biometryName),
                    done: model.biometricsEnabled, working: model.busy && !model.biometricsEnabled,
                    identifier: "onboarding.enableBiometrics"
                ) { Task { await model.enrollBiometrics() } }
            }
            if model.autoFillOffered {
                actionRow(
                    index: 3, symbol: "key.viewfinder", label: Text("term.autofill"),
                    done: model.autoFillEnabled, working: model.autoFillRequesting,
                    identifier: "onboarding.enableAutoFill"
                ) { Task { await model.turnOnAutoFill() } }
            }
            if model.autoFillAsked, !model.autoFillEnabled {
                Text("onboarding.autoFill.settingsHint")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.top, 4)
        .onAppear {
            if reduceMotion { shown = true } else { withAnimation(PersonalLook.bouncy) { shown = true } }
        }
    }

    private func land(_ content: some View, index: Int) -> some View {
        content
            .opacity(shown ? 1 : 0)
            .offset(y: shown || reduceMotion ? 0 : 14)
            .scaleEffect(shown || reduceMotion ? 1 : 0.96)
            .animation(reduceMotion ? .easeOut(duration: 0.2) : PersonalLook.bouncy.delay(Double(index) * 0.09), value: shown)
    }

    private func row(index: Int, symbol: String, tint: Color, label: Text, trailing: Text?) -> some View {
        land(
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(.white)
                    .frame(width: 30, height: 30)
                    .background(tint, in: Circle())
                    .accessibilityHidden(true)
                label.font(.system(size: 17, weight: .medium))
                Spacer(minLength: 8)
                if let trailing { trailing.font(.system(size: 15)).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
            .accessibilityElement(children: .combine),
            index: index)
    }

    private func actionRow(
        index: Int, symbol: String, label: Text, done: Bool, working: Bool, identifier: String,
        action: @escaping () -> Void
    ) -> some View {
        land(
            HStack(spacing: 12) {
                Image(systemName: done ? "checkmark" : symbol)
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(done ? .white : PersonalLook.accent)
                    .frame(width: 30, height: 30)
                    .background(done ? PersonalLook.gauge(90) : PersonalLook.accentSoft, in: Circle())
                    .contentTransition(.symbolEffect(.replace))
                    .accessibilityHidden(true)
                label.font(.system(size: 17, weight: .medium))
                Spacer(minLength: 8)
                if done {
                    Text("app.on").font(.system(size: 15)).foregroundStyle(.secondary)
                        .accessibilityIdentifier(identifier + ".on")
                } else if working {
                    ProgressView().controlSize(.small)
                } else {
                    Button("onboarding.done.turnOn", action: action)
                        .buttonStyle(.glass)
                        .controlSize(.small)
                        .accessibilityIdentifier(identifier)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .frame(minHeight: 58)
            .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
            .animation(PersonalLook.smooth, value: done),
            index: index)
    }
}
#endif
