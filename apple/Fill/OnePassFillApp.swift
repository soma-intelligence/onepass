import AppKit
import ApplicationServices
import FillKit
import OnePassCore
import os

/// "Cléon Fill", the login item that fills logins outside the browsers (spec
/// 2026-11-23-mac-fill-anywhere-design). An agent app (`LSUIElement`): no Dock icon and no menu;
/// its only windows are the pill and the picker. It reaches the Mac app through `BridgeLink`.
@main
@MainActor
final class OnePassFillApp: NSObject, NSApplicationDelegate {
    /// `NSApplication.delegate` is weak: the delegate lives here.
    private static var delegate: OnePassFillApp?

    private let link = BridgeLink()
    private let watcher = FocusWatcher()
    private let pill = Pill()
    private let picker = Picker()
    private let clipboard = Clipboard()
    private var hotKey: HotKey?
    /// Serves agent fills on the frontmost app's web page; runs while the bridge answers and
    /// Accessibility is granted.
    private lazy var agentLoop: AgentLoop = {
        let loop = AgentLoop(link: link, page: AXPage(), allow: Self.agentAllowList())
        loop.onDisconnect = { [weak self] in self?.bridgeReachable = false }
        return loop
    }()
    /// The bridge answered the last status check (and the agent loop has not lost it since).
    private var bridgeReachable = false
    /// When the bridge was last asked for its status while unreachable (one ask per 30 s).
    private var lastBridgeCheck: ContinuousClock.Instant?
    /// The key code and Carbon modifiers `hotKey` was registered with.
    private var hotKeyCombo: (keyCode: Int, modifiers: Int)?
    private var settings = FillSettings.current()
    private var trusted = false
    private var housekeeping: Timer?
    private var follow: Timer?
    /// The element the pill follows (read by `follow`).
    private var followed: AXUIElement?
    /// The field the pill stands in.
    private var pillContext: FieldContext?
    /// The login a click on the pill fills, once the app named one for that field.
    private var offer: Offer?
    /// Bumped with every field: a login that comes for an older one is dropped.
    private var pillTurn: UInt64 = 0
    /// The picker's field, target and pick, from opening to the end of the fill.
    private var session: Session?
    private var nextSessionID: UInt64 = 0
    /// A fill is under way: the shortcut and the pill wait for it to end.
    private var filling = false
    private let log = Logger(subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "app")
#if DEBUG
    /// The grant last written to the Debug test log (`FillTestLog`).
    private var testLoggedTrusted: Bool?
#endif

    /// Opens the main app's "Remplir partout" settings page (the app's `FillAnywhereLink`).
    static let settingsLink = URL(string: "onepass://settings/fill-anywhere")!
    /// Brings the app forward on its lock screen (`BrowserBridge.isUnlockLink` in the app).
    static let unlockLink = URL(string: "onepass://unlock")!

    private struct Session {
        /// Identity of this picker and fill: late answers for an older session are dropped.
        let id: UInt64
        var context: FieldContext
        var kind: FieldKind
        /// What stood around the field when its logins were asked for. Nil until then.
        var place: FieldPlace?
        var picked: FfiFillCandidate?
        var copyKind: FieldKind?
    }

    /// The one login expected in a field.
    private struct Offer {
        let place: FieldPlace
        let candidate: FfiFillCandidate
    }

    /// The field asked for a value is no longer where the login was chosen: another page, another
    /// app, or an approval taken back.
    private struct TargetChanged: Error {}

    static func main() {
        let app = NSApplication.shared
        let delegate = OnePassFillApp()
        Self.delegate = delegate
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        watcher.onChange = { [weak self] context in self?.focusChanged(context) }
        watcher.wantsTree = { [weak self] bundleID in
            guard let self else { return false }
            return self.settings.pillEnabled && !self.settings.isExcluded(bundleID)
        }
        pill.onChoose = { [weak self] in
            guard let self, let context = self.pillContext else { return }
            self.openPicker(for: context)
        }
        pill.onFill = { [weak self] in self?.fillOffer() }
        picker.onPick = { [weak self] candidate, remember in self?.picked(candidate, remember: remember) }
        picker.onSearch = { [weak self] query in self?.search(query) }
        picker.onAction = { [weak self] action in self?.perform(action) }
        picker.onAnswer = { [weak self] allowed in self?.answer(allowed) }
        picker.onClose = { [weak self] in self?.session = nil }
        // Every element read is bounded, not only the app elements (a hung app answers in 0.5 s).
        AX.limitSystemWideTimeout()
        promptForAccessibilityOnFirstRun()
        refresh()
        // The app posts this after it writes a setting: no wait for the next tick.
        if let app = settings.appBundleID {
            DistributedNotificationCenter.default().addObserver(
                forName: FillDefaults.changedNotification(appBundleID: app), object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.refresh() }
            }
        }
        // Posted when any app's Accessibility grant changes. The new value is not readable at
        // once, so the check runs a moment later (the 3 s tick catches it anyway).
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.accessibility.api"), object: nil, queue: .main
        ) { [weak self] _ in
            Timer.scheduledTimer(withTimeInterval: 0.5, repeats: false) { _ in
                MainActor.assumeIsolated { self?.refresh() }
            }
        }
        // Accessibility and the settings can change at any time in the app or System Settings.
        housekeeping = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        lastBridgeCheck = .now
        Task {
            let status = await link.status()
            log.notice("bridge status: \(String(describing: status), privacy: .public)")
#if DEBUG
            FillTestLog.append("bridge=\(String(describing: status))")
#endif
            bridgeReachable = status != .appClosed
            updateAgentLoop()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        agentLoop.stop()
        clipboard.clearNow()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// Applies the Accessibility grant and the settings: watcher, pill and shortcut. Also tells
    /// the app's settings page whether Accessibility is granted (`fill.trusted`).
    private func refresh() {
        settings = FillSettings.current()
        if settings.enabled == false {
            // Turned off in the app: the login item is unregistered, which normally ends this
            // process already. Nothing keeps running behind the user's back. A fill under way
            // ends first (`picked` calls `refresh` when it does).
            guard !filling else { return }
            log.notice("turned off in the app: quitting")
            NSApp.terminate(nil)
            return
        }
        let nowTrusted = AXIsProcessTrusted()
        publishTrusted(nowTrusted)
#if DEBUG
        if testLoggedTrusted != nowTrusted {
            testLoggedTrusted = nowTrusted
            FillTestLog.append("trusted=\(nowTrusted)")
        }
#endif
        if nowTrusted != trusted {
            trusted = nowTrusted
            log.notice("accessibility granted: \(nowTrusted, privacy: .public)")
            if nowTrusted { watcher.start() } else { watcher.stop(); focusChanged(nil) }
        }
        let combo = (keyCode: settings.hotkeyKeyCode, modifiers: settings.hotkeyModifiers)
        if let hotKey, !settings.shortcutEnabled || hotKeyCombo.map({ $0 != combo }) ?? true {
            // Off, or new keys: the old registration goes first.
            hotKey.invalidate()
            self.hotKey = nil
            hotKeyCombo = nil
        }
        if settings.shortcutEnabled, hotKey == nil {
            hotKey = HotKey(keyCode: UInt32(combo.keyCode), modifiers: UInt32(combo.modifiers)) { [weak self] in
                self?.shortcutPressed()
            }
            hotKeyCombo = combo
        }
        if let pillContext, !pillAllowed(for: pillContext) { focusChanged(nil) }
        updateAgentLoop()
    }

    // MARK: Agent loop

    /// Runs the agent loop while the bridge answers and Accessibility is granted, stops it
    /// otherwise. An unreachable bridge is asked again every 30 s, not on every tick.
    private func updateAgentLoop() {
        agentLoop.allow = Self.agentAllowList()
        guard trusted else {
            if agentLoop.isRunning { agentLoop.stop() }
            return
        }
        if bridgeReachable {
            agentLoop.start()
            return
        }
        if agentLoop.isRunning { agentLoop.stop() }
        if let last = lastBridgeCheck, ContinuousClock.now - last < .seconds(30) { return }
        lastBridgeCheck = .now
        Task {
            let status = await link.status()
            guard status != .appClosed, !bridgeReachable else { return }
            bridgeReachable = true
            updateAgentLoop()
        }
    }

    /// Claude, plus the apps the user allowed in the Mac app (`agentAllowedApps`, JSON of
    /// `[AllowedApp]` in the App Group defaults). A missing or malformed list adds nothing.
    static func agentAllowList() -> AgentAllowList {
        let defaults = FillSettings.sharedDefaults(bundle: .main)
        let raw = defaults?.data(forKey: FillDefaults.Key.agentAllowedApps)
            ?? defaults?.string(forKey: FillDefaults.Key.agentAllowedApps).map { Data($0.utf8) }
        let extra = raw.flatMap { try? JSONDecoder().decode([AllowedApp].self, from: $0) } ?? []
        return AgentAllowList(extra: extra)
    }

    /// Writes `fill.trusted` when it differs from the grant (cheap: once per change).
    private func publishTrusted(_ granted: Bool) {
        guard let defaults = FillSettings.sharedDefaults(bundle: .main) else { return }
        if defaults.object(forKey: FillDefaults.Key.trusted) as? Bool != granted {
            defaults.set(granted, forKey: FillDefaults.Key.trusted)
        }
    }

    /// The first launch with no grant asks the system once, which also lists "Cléon Fill" in
    /// Privacy & Security > Accessibility, where the app's settings page sends the user. Later
    /// launches never prompt: the page's "Ouvrir les réglages" is the way back.
    private func promptForAccessibilityOnFirstRun() {
        guard !AXIsProcessTrusted() else { return }
#if DEBUG
        // A UI test run never raises a system prompt: it skips without the grant.
        guard !FillTestLog.isActive else { return }
#endif
        // Turned off in the app: no prompt, `refresh` quits right after.
        guard FillSettings.current().enabled != false else { return }
        let defaults = FillSettings.sharedDefaults(bundle: .main)
        guard defaults?.object(forKey: FillDefaults.Key.trusted) == nil else { return }
        // The value of `kAXTrustedCheckOptionPrompt` (a C global Swift 6 will not read here).
        let options = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
    }

    // MARK: Pill

    private func pillAllowed(for context: FieldContext) -> Bool {
        trusted && settings.pillEnabled && !settings.isExcluded(context.snapshot.bundleID)
            && context.snapshot.frame != .zero
    }

    private func focusChanged(_ context: FieldContext?) {
        follow?.invalidate()
        follow = nil
        followed = nil
        offer = nil
        pillTurn &+= 1
        guard let context, pillAllowed(for: context), let element = context.element else {
            pillContext = nil
            pill.hide()
            return
        }
        pillContext = context
        followed = element
        pill.show(at: context.snapshot.frame)
#if DEBUG
        FillTestLog.append("pill=\(String(describing: context.kind))")
#endif
        // Moves and scrolls give no focus notification: the frame is read again while shown.
        follow = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let element = self.followed else { return }
                if let frame = AX.frame(element), frame != .zero {
                    self.pill.move(to: frame)
                } else {
                    self.focusChanged(nil)
                }
            }
        }
        let turn = pillTurn
        Task { await predict(for: context, turn: turn) }
    }

    /// Asks the app for the login of the field and puts it on the pill, when the first one is for
    /// this very target. A closed app, a locked vault or a doubt leave the key: its click opens the
    /// picker, which says why. Never brings the app forward.
    private func predict(for context: FieldContext, turn: UInt64) async {
        let place = await FieldPlace.read(context, kind: context.kind, answers: FillSettings.webApps())
        guard turn == pillTurn, let found = try? await link.candidates(for: place.target, front: place.front, shown: place.shown),
            turn == pillTurn
        else { return }
        let rows = Self.offered(found, kind: context.kind, access: place.access)
        guard let first = PillChoice.predicted(rows.map(Self.match), for: context.kind) else { return }
        offer = Offer(place: place, candidate: rows[first])
        pill.offer(rows[first], at: context.element.flatMap { AX.frame($0) } ?? context.snapshot.frame)
#if DEBUG
        FillTestLog.append("offer=\(String(describing: context.kind))")
#endif
    }

    /// The click on the login the pill shows.
    private func fillOffer() {
        guard !filling, let context = pillContext, let offer else { return }
        nextSessionID &+= 1
        session = Session(id: nextSessionID, context: context, kind: context.kind, place: offer.place)
        pill.hide()
        picked(offer.candidate, remember: false)
    }

    /// The logins a field of `kind` may show: those with a code for a code, and next to a web page
    /// the app has no right to, only the logins that name the app itself.
    private static func offered(
        _ found: [FfiFillCandidate], kind: FieldKind, access: WebAccess
    ) -> [FfiFillCandidate] {
        let own = access.mayGuessByTitle ? found : found.filter { $0.matchQuality == .exactHost }
        return PillChoice.offered(own.map(match), for: kind).map { own[$0] }
    }

    private static func match(_ login: FfiFillCandidate) -> PillChoice.Match {
        PillChoice.Match(exact: login.matchQuality == .exactHost, hasCode: login.hasTotp)
    }

    // MARK: Picker

    private func shortcutPressed() {
        guard AXIsProcessTrusted() else {
            // No Accessibility: the setup screen in the app's settings.
            openApp(Self.settingsLink)
            return
        }
        // A fill under way keeps the keyboard: a second press is ignored.
        guard !filling else { return }
        guard let pid = FocusWatcher.frontmostPID() else { return }
        Task {
            // An app the pill leaves alone was never asked for its fields.
            await watcher.prepare(pid: pid)
            guard !filling, FocusWatcher.frontmostPID() == pid, let context = FocusWatcher.context(pid: pid) else {
                return
            }
            openPicker(for: context)
        }
    }

    private func openPicker(for context: FieldContext) {
        guard !filling else { return }
        // The shortcut on a field nothing names (a remote desktop canvas, a custom view): the
        // password, typed into the focused element.
        let kind: FieldKind = context.kind == .other ? .password : context.kind
        nextSessionID &+= 1
        session = Session(id: nextSessionID, context: context, kind: kind)
        pill.hide()
        picker.open(near: anchor(of: context), query: nil)
        let id = nextSessionID
        Task {
            await settleKind(id)
            await load(id)
        }
    }

    /// The shortcut opens on a field read alone: whether it takes a username is settled with the
    /// picker already up.
    private func settleKind(_ id: UInt64) async {
        guard let session, session.id == id, session.context.kind == .other else { return }
        let context = await AX.resolveUsername(session.context)
        guard isCurrent(id), context.kind == .username else { return }
        self.session?.context = context
        self.session?.kind = .username
    }

    /// The frame to open the picker or a message at: the text field's, else none (screen centre).
    private func anchor(of context: FieldContext) -> CGRect? {
        context.isTextInput && context.element != nil ? context.snapshot.frame : nil
    }

    /// Whether `id` is still the open session. An old fill, unlock or search never touches a
    /// newer one.
    private func isCurrent(_ id: UInt64) -> Bool {
        session?.id == id
    }

    /// The bridge's state, then the candidates; no match opens on a search with the window title.
    /// Where the field stands is read again each time: the answer about the app may just have changed.
    private func load(_ id: UInt64) async {
        guard let session, session.id == id else { return }
        let status = await link.status()
        guard isCurrent(id) else { return }
        switch status {
        case .appClosed:
            picker.show(.message(String(localized: "fill.picker.appClosed"), action: .openApp))
            return
        case .locked:
            picker.show(.message(String(localized: "fill.picker.locked"), action: .unlock))
            return
        case .unlocked:
            break
        }
        let place = await FieldPlace.read(session.context, kind: session.kind, answers: FillSettings.webApps())
        guard isCurrent(id) else { return }
        self.session?.place = place
        // A login found by hand next to a page the app has no right to is kept only on purpose.
        picker.setRemember(shown: Self.mayRemember(place.target), on: place.access == .app)
        do {
            let found = try await link.candidates(for: place.target, front: place.front, shown: place.shown)
            guard isCurrent(id) else { return }
            let rows = Self.offered(found, kind: session.kind, access: place.access)
            if !rows.isEmpty || !place.access.mayGuessByTitle {
                let note = rows.isEmpty ? String(localized: "fill.picker.noMatch") : nil
                picker.show(.list(rows, note: note ?? urlNote(place), host: Self.askedHost(place.access)))
                return
            }
            let title = session.context.snapshot.windowTitle?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let results = title.isEmpty ? [] : try await link.search(String(title.prefix(200)))
            guard isCurrent(id) else { return }
            let shown = Self.offered(results, kind: session.kind, access: place.access)
            picker.show(.list(shown, note: urlNote(place) ?? Self.emptyNote(found: found, kind: session.kind)))
            if !title.isEmpty { picker.setQuery(title) }
        } catch {
            guard isCurrent(id) else { return }
            picker.show(Self.state(for: error))
        }
    }

    /// Why the list is a search: no login here, or none with a code for a code field.
    private static func emptyNote(found: [FfiFillCandidate], kind: FieldKind) -> String {
        kind == .oneTimeCode && !found.isEmpty
            ? String(localized: "fill.picker.noCode") : String(localized: "fill.picker.noMatch")
    }

    /// The page an app that is no browser shows, while the person has not said what to do there.
    private static func askedHost(_ access: WebAccess) -> String? {
        if case .ask(let host, _) = access { return host }
        return nil
    }

    /// The answer to "Offer its accounts here?". It goes to the app that was asked about: its
    /// signature is read again, and another app under the same id gets the question again.
    private func answer(_ allowed: Bool) {
        guard let session, case .ask(_, let asked)? = session.place?.access else { return }
        let id = session.id
        let pid = session.context.pid
        picker.show(.loading)
        Task {
            let running = await AX.offMain { AXPage.signer(pid: pid).app }.value
            guard isCurrent(id) else { return }
            if running == asked { FillSettings.answerWebApp(allowed, for: asked) }
            await load(id)
        }
    }

    /// "Remember for this app": only for an app target that is no browser. A browser whose page
    /// gave no URL has an app target, and its entry would match every page it shows (the bridge
    /// refuses to write one too).
    static func mayRemember(_ target: FillTarget) -> Bool {
        guard case .app(let bundleID, _) = target else { return false }
        return !KnownBrowsers.contains(bundleID)
    }

    /// A browser whose page gave no URL: say why the list is a search.
    private func urlNote(_ place: FieldPlace) -> String? {
        guard case .app(let bundleID, _) = place.target, KnownBrowsers.contains(bundleID) else { return nil }
        return String(localized: "fill.picker.urlUnreadable")
    }

    private func search(_ query: String) {
        guard let session else { return }
        let id = session.id
        let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            if text.isEmpty {
                await load(id)
                return
            }
            do {
                // The person names the login: every match shows, whatever the field is.
                let results = try await link.search(String(text.prefix(200)))
                guard isCurrent(id) else { return }
                picker.show(.list(results, note: nil))
            } catch {
                guard isCurrent(id) else { return }
                picker.show(Self.state(for: error))
            }
        }
    }

    private func picked(_ candidate: FfiFillCandidate, remember: Bool) {
        guard var session, !filling else { return }
        session.picked = candidate
        self.session = session
        filling = true
        Task {
            await fill(session, candidate: candidate, remember: remember)
            filling = false
            // A change held back during the fill (turned off in the app) applies now.
            refresh()
        }
    }

    /// The flow for the picked login: the values are asked for one at a time, by the filler.
    private func fill(_ session: Session, candidate: FfiFillCandidate, remember: Bool) async {
        // The tree walks (password below, code below) run now, off the main thread.
        let context = await AX.resolveUsername(session.context)
        // A plain field the walk found a password below is the username after all.
        let kind: FieldKind = context.kind == .username ? .username : session.kind
        var elements: [FieldKind: AXUIElement] = [:]
        if let password = context.passwordBelow { elements[.password] = password }
        if candidate.hasTotp, let code = await codeField(after: context) { elements[.oneTimeCode] = code }
        // The place the logins were asked for, or the one of now for a login found by a search alone.
        let place: FieldPlace
        if let known = session.place {
            place = known
        } else {
            place = await FieldPlace.read(context, kind: kind, answers: FillSettings.webApps())
        }
        guard isCurrent(session.id) else { return }
        var session = session
        session.place = place
        let steps: [FillStep] =
            kind == .oneTimeCode
            ? [.value(.oneTimeCode)]
            : FillFlow.steps(
                focused: kind, hasPasswordBelow: context.hasPasswordBelow,
                hasTotp: elements[.oneTimeCode] != nil, passwordKnown: elements[.password] != nil)
        let appName = BridgeLink.appName(pid: context.pid)
        let filler = Filler(clipboard: clipboard, typingDelayMs: settings.typingDelayMs)
        let link = self.link
        // Never remembered in a browser, whatever the picker sent.
        var rememberNext = remember && Self.mayRemember(place.target)
        let outcome = await filler.fill(
            steps: steps,
            values: { kind in
                // Remembered once, with the first value.
                defer { rememberNext = false }
                let target = try await Self.checkedTarget(place, context: context)
                return try await link.value(
                    target: target, itemID: candidate.itemId, field: kind, remember: rememberNext,
                    appName: appName, front: place.front)
            },
            guard: context.focusGuard, elements: elements)
        log.notice("fill ended: \(String(describing: outcome), privacy: .public)")
        // A newer session (the picker opened again meanwhile) owns the screen now.
        guard isCurrent(session.id) else { return }
        let frame = anchor(of: context)
        switch outcome {
        case .done(.clipboard):
            self.session = nil
            pill.flash(String(localized: "fill.pill.copied"), near: frame)
        case .done:
            self.session = nil
        case .stoppedFocusChanged:
            self.session = nil
            pill.flash(String(localized: "fill.pill.focusChanged"), near: frame)
        case .secureInputElsewhere:
            reopen(session, copy: filler.lastKind, .message(String(localized: "fill.picker.secureInput"), action: .copy))
        case .failed:
            if filler.lastError is TargetChanged {
                self.session = nil
                pill.flash(String(localized: "fill.pill.focusChanged"), near: frame)
            } else if let error = filler.lastError {
                reopen(session, copy: nil, Self.state(for: error))
            } else {
                reopen(session, copy: filler.lastKind, .message(String(localized: "fill.picker.failed"), action: .copy))
            }
        }
    }

    /// The target to name with the next value: the one of the element focused now, its page, the
    /// signature of its app and the answers read again, when it is still the one the login was chosen
    /// for. Before each value, since a page may load another between two of them.
    private static func checkedTarget(_ place: FieldPlace, context: FieldContext) async throws -> FillTarget {
        guard
            let now = await FieldPlace.current(
                pid: context.pid, bundleID: context.snapshot.bundleID, answers: FillSettings.webApps()),
            TargetResolver.isSame(place.target, now)
        else { throw TargetChanged() }
        return now
    }

    /// The one-time code field right below the password (the focused one, or the one below the
    /// username), when it asks for a code. The walk runs off the main thread.
    private func codeField(after context: FieldContext) async -> AXUIElement? {
        guard let password = context.kind == .username ? context.passwordBelow : context.element else { return nil }
        let input = Unchecked(value: (password, context.snapshot))
        return await AX.offMain { () -> AXUIElement? in
            let (password, snapshot) = input.value
            guard let frame = AX.frame(password) else { return nil }
            let window = AX.element(password, kAXWindowAttribute)
            guard let below = AX.fieldBelow(password, frame: frame, within: AX.scanRoot(password, window: window))
            else { return nil }
            let belowSnapshot = AX.snapshot(
                below, pid: snapshot.pid, bundleID: snapshot.bundleID, window: window,
                windowTitle: snapshot.windowTitle)
            return FieldClassifier.kind(belowSnapshot, above: nil) == .oneTimeCode ? below : nil
        }.value
    }

    private func reopen(_ session: Session, copy kind: FieldKind?, _ state: PickerState) {
        var next = session
        next.copyKind = kind
        self.session = next
        picker.open(near: anchor(of: session.context), query: nil)
        picker.show(state)
    }

    private func perform(_ action: PickerAction) {
        guard let id = session?.id else { return }
        switch action {
        case .openApp:
            picker.close()
            session = nil
            openApp(Self.unlockLink)
        case .unlock:
            picker.show(.loading)
            Task { await unlockAndWait(id) }
        case .copy:
            Task { await copyValue(id) }
        }
    }

    /// Asks the app to come forward and unlock, then loads the list once it is unlocked (for two
    /// minutes at most, while this session's picker is open).
    private func unlockAndWait(_ id: UInt64) async {
        var status = await link.unlock()
        guard isCurrent(id) else { return }
        if status == .appClosed {
            openApp(Self.unlockLink)
        }
        for _ in 0..<120 where status != .unlocked {
            try? await Task.sleep(for: .seconds(1))
            guard isCurrent(id) else { return }
            status = await link.status()
        }
        if status == .unlocked, isCurrent(id) { await load(id) }
    }

    /// "Copier": the value of the field that could not be filled, on the clipboard.
    private func copyValue(_ id: UInt64) async {
        guard let session, session.id == id, let candidate = session.picked else { return }
        let kind = session.copyKind ?? session.kind
        do {
            guard let place = session.place else { throw TargetChanged() }
            let secret = try await link.value(
                target: try await Self.checkedTarget(place, context: session.context), itemID: candidate.itemId,
                field: kind, remember: false, appName: BridgeLink.appName(pid: session.context.pid),
                front: place.front)
            guard isCurrent(id) else { return }
            guard clipboard.copy(secret) else {
                picker.show(.message(String(localized: "fill.picker.failed"), action: nil))
                return
            }
            picker.close()
            self.session = nil
            pill.flash(String(localized: "fill.pill.copied"), near: nil)
        } catch {
            guard isCurrent(id) else { return }
            picker.show(Self.state(for: error))
        }
    }

    /// The picker's message for a bridge error (spec, Errors).
    static func state(for error: any Error) -> PickerState {
        if error is TargetChanged {
            return .message(String(localized: "fill.pill.focusChanged"), action: nil)
        }
        guard let error = error as? OnePassError else {
            return .message(String(localized: "fill.picker.error"), action: nil)
        }
        switch error {
        case .AppClosed:
            return .message(String(localized: "fill.picker.appClosed"), action: .openApp)
        case .Locked:
            return .message(String(localized: "fill.picker.locked"), action: .unlock)
        case .NotFound:
            return .message(String(localized: "fill.picker.notFound"), action: nil)
        case .Validation(field: "bridge", reason: let reason):
            switch reason {
            case "timeout": return .message(String(localized: "fill.picker.timeout"), action: nil)
            case "origin_mismatch": return .message(String(localized: "fill.picker.originMismatch"), action: nil)
            case "not_allowed": return .message(String(localized: "fill.picker.notAllowed"), action: nil)
            // Touch ID refused or cancelled for an item that asks for it again.
            case "reprompt_required": return .message(String(localized: "fill.picker.repromptCancelled"), action: nil)
            case "rate_limited": return .message(String(localized: "fill.picker.rateLimited"), action: nil)
            default: return .message(String(localized: "fill.picker.error"), action: nil)
            }
        default:
            return .message(String(localized: "fill.picker.error"), action: nil)
        }
    }

    // MARK: The main app

    /// Opens `url` in the Mac app this helper ships in (its own copy, not another build that
    /// claims `onepass://`), launching it when needed.
    private func openApp(_ url: URL) {
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        guard let app = Self.mainAppURL(appBundleID: settings.appBundleID) else {
            NSWorkspace.shared.open(url)
            return
        }
        NSWorkspace.shared.open([url], withApplicationAt: app, configuration: configuration) { _, error in
            if let error {
                Logger(subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "app")
                    .error("main app not opened: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// `OnePass.app`, four levels above `Contents/Library/LoginItems/OnePass Fill.app`, when its
    /// bundle id is the expected one; else the app LaunchServices knows by that id.
    static func mainAppURL(appBundleID: String?) -> URL? {
        var url = Bundle.main.bundleURL
        for _ in 0..<4 { url.deleteLastPathComponent() }
        if let id = Bundle(url: url)?.bundleIdentifier, id == appBundleID { return url }
        return appBundleID.flatMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }
    }
}
