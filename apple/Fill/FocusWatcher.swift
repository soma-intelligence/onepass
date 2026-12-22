import AppKit
import ApplicationServices
import FillKit
import os

/// A focused field the helper may fill: its attributes, its kind, and the elements the flow needs.
struct FieldContext {
    let snapshot: FieldSnapshot
    var kind: FieldKind
    /// The focused element, a text input or not (a remote desktop canvas, a custom view: the
    /// guard and the typed keys follow it). Nil only when the app exposes no focused element.
    let element: AXUIElement?
    /// The app's focused window when the field was picked: part of the guard, so a fill never
    /// goes into another window of the same app.
    let window: AXUIElement?
    let pid: pid_t
    /// Whether `element` is a text input (the pill and the Accessibility set need one).
    let isTextInput: Bool
    /// The password field right below a username field, once `AX.resolveBelow` found it.
    var passwordBelow: AXUIElement?

    var hasPasswordBelow: Bool { passwordBelow != nil }

    /// What the guard compares in this process: the element and its window.
    var target: ElementID { ElementID.of(element: element, window: window) }

    /// The focus guard for this field: this process, this element, this window.
    var focusGuard: FocusGuard { FocusGuard(pid: pid, elementID: target) }
}

/// An Accessibility element as the guard compares it: `CFEqual` (two reads of the same field or
/// window give equal elements) and `CFHash`.
struct AXRef: Hashable {
    let element: AXUIElement

    static func == (a: AXRef, b: AXRef) -> Bool { CFEqual(a.element, b.element) }
    func hash(into hasher: inout Hasher) { hasher.combine(CFHash(element)) }
}

/// The focused element and window, compared together (FillKit `FocusTarget`).
typealias ElementID = FocusTarget<AXRef>

extension FocusTarget where Element == AXRef {
    static func of(element: AXUIElement?, window: AXUIElement?) -> ElementID {
        ElementID(element: element.map(AXRef.init), window: window.map(AXRef.init))
    }
}

/// Follows the focused element of the frontmost app (spec, FocusWatcher): one `AXObserver` for
/// that app, rebuilt on every activation and released on deactivation, on the main run loop.
/// Reports a `FieldContext` when the focus lands on a password, the username above one, the
/// identifier step of a sign-in or a one-time code, and nil when it leaves. The helper's own process
/// is never watched.
@MainActor
final class FocusWatcher {
    /// Called on the main actor with the new field, or nil when the focus left a fillable field.
    var onChange: ((FieldContext?) -> Void)?
    /// Whether the pill may show in the app of this bundle id: only then is the app asked for its
    /// tree as it comes forward, since building it costs a browser some speed.
    var wantsTree: ((String) -> Bool)?

    private var observer: AXObserver?
    private var observedApp: AXUIElement?
    private var observedPID: pid_t?
    /// Bumped on every focus change: a field-below walk that finishes late is dropped.
    private var generation = 0
    /// A field was reported since the last focus change.
    private var reported = false
    /// The processes already asked for their tree.
    private var asked: Set<pid_t> = []
    private var tokens: [NSObjectProtocol] = []
    private let ownPID = ProcessInfo.processInfo.processIdentifier
    private static let log = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "focus")

    func start() {
        guard tokens.isEmpty else { return }
        let center = NSWorkspace.shared.notificationCenter
        tokens.append(
            center.addObserver(
                forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
            ) { [weak self] note in
                let pid = (note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?
                    .processIdentifier
                MainActor.assumeIsolated { self?.attach(pid: pid) }
            })
        tokens.append(
            center.addObserver(
                forName: NSWorkspace.didDeactivateApplicationNotification, object: nil, queue: .main
            ) { [weak self] note in
                let pid = (note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?
                    .processIdentifier
                MainActor.assumeIsolated {
                    guard let self, pid == self.observedPID else { return }
                    self.release()
                    self.onChange?(nil)
                }
            })
        tokens.append(
            center.addObserver(
                forName: NSWorkspace.didTerminateApplicationNotification, object: nil, queue: .main
            ) { [weak self] note in
                let pid = (note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?
                    .processIdentifier
                // The system gives the number to another process later.
                MainActor.assumeIsolated { if let pid { self?.asked.remove(pid) } }
            })
        attach(pid: NSWorkspace.shared.frontmostApplication?.processIdentifier)
    }

    func stop() {
        tokens.forEach { NSWorkspace.shared.notificationCenter.removeObserver($0) }
        tokens.removeAll()
        // The end of a process goes unseen from here on.
        asked.removeAll()
        release()
    }

    /// A new observer for `pid` (the app that just came forward), the old one released first.
    private func attach(pid: pid_t?) {
        release()
        guard let pid, pid != ownPID, AXIsProcessTrusted() else {
            onChange?(nil)
            return
        }
        var made: AXObserver?
        let status = AXObserverCreate(
            pid,
            { _, element, notification, refcon in
                guard let refcon else { return }
                let watcher = Unmanaged<FocusWatcher>.fromOpaque(refcon).takeUnretainedValue()
                let name = notification as String
                // Delivered on the main run loop, where the source was added.
                MainActor.assumeIsolated { watcher.received(name, element: element) }
            }, &made)
        guard status == .success, let made else {
            Self.log.debug("no observer for pid \(pid, privacy: .public): \(status.rawValue, privacy: .public)")
            onChange?(nil)
            return
        }
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        let me = Unmanaged.passUnretained(self).toOpaque()
        let added = AXObserverAddNotification(made, app, kAXFocusedUIElementChangedNotification as CFString, me)
        guard added == .success else {
            // An app with no accessibility tree (some games, some Qt builds): nothing to follow.
            Self.log.debug("focus not observable in pid \(pid, privacy: .public): \(added.rawValue, privacy: .public)")
            onChange?(nil)
            return
        }
        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(made), .commonModes)
        observer = made
        observedApp = app
        observedPID = pid
        look(pid: pid)
        if let bundleID = NSRunningApplication(processIdentifier: pid)?.bundleIdentifier, wantsTree?(bundleID) == true {
            Task { await openTree(pid: pid) }
        }
    }

    // MARK: The app's tree

    /// Asks the app of `pid` for its whole tree, once per process, and looks at the focus again: an
    /// Electron or Chromium app builds the tree of its page after the question, and tells nothing.
    private func openTree(pid: pid_t) async {
        guard await askForTree(pid: pid) else { return }
        let seen = generation
        for delay in [300, 700, 1500] {
            try? await Task.sleep(for: .milliseconds(delay))
            guard observedPID == pid, generation == seen, !reported else { return }
            look(pid: pid, again: true)
        }
    }

    /// The same question before the shortcut reads the focus of an app the pill leaves alone. Returns
    /// at once when the app was asked before.
    func prepare(pid: pid_t) async {
        guard await askForTree(pid: pid) else { return }
        try? await Task.sleep(for: .milliseconds(300))
    }

    /// Sets the attributes `AppEngine` names, off the main thread: a busy app takes the question
    /// late. True when the app may build a tree for it: false for a native app, or one asked before.
    private func askForTree(pid: pid_t) async -> Bool {
        guard AXIsProcessTrusted(), let app = NSRunningApplication(processIdentifier: pid),
            asked.insert(pid).inserted
        else { return false }
        let bundleID = app.bundleIdentifier
        let frameworks = app.bundleURL?.appending(path: "Contents/Frameworks", directoryHint: .isDirectory)
        return await AX.offMain {
            let names = frameworks.flatMap {
                try? FileManager.default.contentsOfDirectory(atPath: $0.path(percentEncoded: false))
            }
            let element = AXUIElementCreateApplication(pid)
            AX.limitTimeout(element)
            let engine = AppEngine.of(bundleID: bundleID, frameworks: names ?? [])
            var taken = false
            for request in engine.treeRequests {
                taken = AXUIElementSetAttributeValue(element, request as CFString, kCFBooleanTrue) == .success || taken
            }
            return taken || engine != .native
        }.value
    }

    // MARK: The focus

    /// Removes the observer from the run loop and drops it.
    private func release() {
        if let observer, let observedApp {
            AXObserverRemoveNotification(observer, observedApp, kAXFocusedUIElementChangedNotification as CFString)
            CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .commonModes)
        }
        observer = nil
        observedApp = nil
        observedPID = nil
    }

    private func received(_ notification: String, element: AXUIElement) {
        guard let pid = observedPID, notification == kAXFocusedUIElementChangedNotification as String else { return }
        look(pid: pid)
    }

    /// Reports the fillable field focused in `pid` now, if any. A password or a code answers at once.
    /// A plain text field may be a username: the walk around it runs off the main thread, and its
    /// answer is reported only if the focus has not moved meanwhile. `again` looks at a focus already
    /// reported as no field, and stays silent when it still is none.
    private func look(pid: pid_t, again: Bool = false) {
        if !again {
            generation &+= 1
            reported = false
        }
        guard let context = Self.context(pid: pid), context.isTextInput, context.element != nil else {
            if !again { onChange?(nil) }
            return
        }
        if context.kind == .password || context.kind == .oneTimeCode {
            report(context)
            return
        }
        if !again { onChange?(nil) }
        guard AX.mayBeUsername(context.snapshot) else { return }
        let seen = generation
        Task { [weak self] in
            let resolved = await AX.resolveUsername(context)
            guard let self, seen == self.generation, self.observedPID == pid, !self.reported,
                resolved.kind == .username, let now = FocusWatcher.focusedElement(pid: pid),
                let element = resolved.element, CFEqual(now, element)
            else { return }
            self.report(resolved)
        }
    }

    private func report(_ context: FieldContext) {
        reported = true
        onChange?(context)
    }

    // MARK: Reading the focus

    /// The frontmost app's pid, never the helper's.
    static func frontmostPID() -> pid_t? {
        guard let app = NSWorkspace.shared.frontmostApplication,
            app.processIdentifier != ProcessInfo.processInfo.processIdentifier
        else { return nil }
        return app.processIdentifier
    }

    /// The element focused in `pid`.
    static func focusedElement(pid: pid_t) -> AXUIElement? {
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        return AX.element(app, kAXFocusedUIElementAttribute)
    }

    /// The window focused in `pid`.
    static func focusedWindow(pid: pid_t) -> AXUIElement? {
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        return AX.element(app, kAXFocusedWindowAttribute)
    }

    /// The focused element of `pid`, classified on its own attributes (cheap: no walk of the
    /// tree; `AX.resolveBelow` adds the field below when needed). A focused element that is not a
    /// text input is kept, for the guard and the typed keys; with none at all, the context names
    /// the app alone (window title only), so the shortcut can still offer a search.
    static func context(pid: pid_t) -> FieldContext? {
        guard let bundleID = NSRunningApplication(processIdentifier: pid)?.bundleIdentifier else { return nil }
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        let window = AX.element(app, kAXFocusedWindowAttribute)
        let windowTitle = window.flatMap { AX.string($0, kAXTitleAttribute) }
        guard let element = AX.element(app, kAXFocusedUIElementAttribute) else {
            let snapshot = FieldSnapshot(pid: pid, bundleID: bundleID, windowTitle: windowTitle,
                url: window.flatMap(AX.documentURL))
            return FieldContext(
                snapshot: snapshot, kind: .other, element: nil, window: window, pid: pid, isTextInput: false)
        }
        let snapshot = AX.snapshot(element, pid: pid, bundleID: bundleID, window: window, windowTitle: windowTitle)
        guard AX.isTextInput(element) else {
            return FieldContext(
                snapshot: snapshot, kind: .other, element: element, window: window, pid: pid, isTextInput: false)
        }
        return FieldContext(
            snapshot: snapshot, kind: FieldClassifier.kind(snapshot, above: nil), element: element, window: window,
            pid: pid, isTextInput: true)
    }
}

/// A value that crosses to the background queue and back. Accessibility reads are thread safe;
/// the elements inside are only read there, never mutated.
struct Unchecked<T>: @unchecked Sendable {
    let value: T
}

/// Small Accessibility readers. Every call is bounded by the messaging timeout: the system-wide
/// one set at launch (`limitSystemWideTimeout`), and the app element's own.
enum AX {
    static let timeout: Float = 0.5

    /// A hung app answers no faster than this, instead of the default 6 s.
    static func limitTimeout(_ element: AXUIElement) {
        AXUIElementSetMessagingTimeout(element, timeout)
    }

    /// The default for every element the helper reads, set once at launch.
    static func limitSystemWideTimeout() {
        AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), timeout)
    }

    private static let walkQueue = DispatchQueue(label: "me.somalabs.onepass.fill.ax", qos: .userInitiated)

    /// Runs `work` (Accessibility reads only) on a background queue.
    static func offMain<T>(_ work: @escaping @Sendable () -> T) async -> Unchecked<T> {
        await withCheckedContinuation { continuation in
            walkQueue.async { continuation.resume(returning: Unchecked(value: work())) }
        }
    }

    /// Whether `snapshot` may turn out to be a username once what stands around it is read.
    static func mayBeUsername(_ snapshot: FieldSnapshot) -> Bool {
        snapshot.role == kAXTextFieldRole as String || SignInStep.mayBeIdentifier(snapshot)
    }

    /// `resolveBelow`, then the identifier step of a sign-in, whose password comes on the next page.
    @MainActor static func resolveUsername(_ context: FieldContext) async -> FieldContext {
        var resolved = await resolveBelow(context)
        guard resolved.kind == .other, let element = resolved.element,
            SignInStep.mayBeIdentifier(resolved.snapshot)
        else { return resolved }
        let input = Unchecked(value: (element, resolved.snapshot))
        let isStep = await offMain {
            let (element, snapshot) = input.value
            guard let around = surroundings(of: element, snapshot) else { return false }
            return SignInStep.isIdentifier(snapshot, around: around)
        }.value
        if isStep { resolved.kind = .username }
        return resolved
    }

    /// The other inputs and the buttons shown in the web page of `element`, else in its window. Nil
    /// when the walk was cut short: a page half read says nothing of what it is for.
    private static func surroundings(of element: AXUIElement, _ snapshot: FieldSnapshot) -> FieldSurroundings? {
        let window = self.element(element, kAXWindowAttribute)
        guard let root = scanRoot(element, window: window) else { return nil }
        let page = PageRef(inWebArea: snapshot.inWebArea, url: snapshot.url)
        var around = FieldSurroundings(pageTitle: snapshot.inWebArea ? string(root, kAXTitleAttribute) : nil)
        let whole = walk(root, limit: 1500, seconds: 1) { node in
            if node.isTextInput {
                guard !CFEqual(node.element, element) else { return false }
                let other = self.snapshot(
                    node.element, pid: snapshot.pid, bundleID: snapshot.bundleID, window: window,
                    windowTitle: snapshot.windowTitle, page: page)
                if other.frame.width > 0, other.frame.height > 0 { around.others.append(other) }
                return false
            }
            guard node.role == kAXButtonRole as String else { return true }
            if let title = text(of: node.element) { around.buttons.append(title) }
            return false
        }
        return whole ? around : nil
    }

    /// `context` with its username role settled: a plain text field with a password right below
    /// it becomes `.username` and keeps that password element. The tree walk runs off main.
    @MainActor static func resolveBelow(_ context: FieldContext) async -> FieldContext {
        guard context.isTextInput, context.kind == .other, context.passwordBelow == nil,
            context.snapshot.role == kAXTextFieldRole as String, let element = context.element
        else { return context }
        let input = Unchecked(value: (element, context.snapshot))
        let found = await offMain { () -> (AXUIElement, FieldSnapshot)? in
            let (element, snapshot) = input.value
            let window = self.element(element, kAXWindowAttribute)
            guard let below = fieldBelow(element, frame: snapshot.frame, within: scanRoot(element, window: window))
            else { return nil }
            let found = self.snapshot(
                below, pid: snapshot.pid, bundleID: snapshot.bundleID, window: window,
                windowTitle: snapshot.windowTitle)
            // An address bar over a page's password is not its username.
            return found.inWebArea == snapshot.inWebArea ? (below, found) : nil
        }.value
        guard let found else { return context }
        var resolved = context
        resolved.kind = FieldClassifier.kind(context.snapshot, above: nil, below: found.1)
        if resolved.kind == .username { resolved.passwordBelow = found.0 }
        return resolved
    }

    static func value(_ element: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var out: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute as CFString, &out) == .success else { return nil }
        return out
    }

    static func string(_ element: AXUIElement, _ attribute: String) -> String? {
        guard let s = value(element, attribute) as? String, !s.isEmpty else { return nil }
        return s
    }

    static func element(_ element: AXUIElement, _ attribute: String) -> AXUIElement? {
        guard let raw = value(element, attribute), CFGetTypeID(raw) == AXUIElementGetTypeID() else { return nil }
        return (raw as! AXUIElement)
    }

    static func elements(_ element: AXUIElement, _ attribute: String) -> [AXUIElement] {
        guard let raw = value(element, attribute) as? [AnyObject] else { return [] }
        return raw.compactMap { item in
            CFGetTypeID(item) == AXUIElementGetTypeID() ? (item as! AXUIElement) : nil
        }
    }

    /// The element's frame in Accessibility coordinates (top left of the main screen, y down).
    static func frame(_ element: AXUIElement) -> CGRect? {
        if let raw = value(element, "AXFrame"), CFGetTypeID(raw) == AXValueGetTypeID() {
            var rect = CGRect.zero
            if AXValueGetValue(raw as! AXValue, .cgRect, &rect) { return rect }
        }
        guard let p = value(element, kAXPositionAttribute), let s = value(element, kAXSizeAttribute),
            CFGetTypeID(p) == AXValueGetTypeID(), CFGetTypeID(s) == AXValueGetTypeID()
        else { return nil }
        var origin = CGPoint.zero
        var size = CGSize.zero
        guard AXValueGetValue(p as! AXValue, .cgPoint, &origin), AXValueGetValue(s as! AXValue, .cgSize, &size)
        else { return nil }
        return CGRect(origin: origin, size: size)
    }

    /// FillKit's one list of text input roles (`FillDecision.textInputRoles`).
    static func isTextInput(_ element: AXUIElement) -> Bool {
        FillDecision.isTextInput(role: string(element, kAXRoleAttribute), subrole: string(element, kAXSubroleAttribute))
    }

    /// Where an element sits: in a web page, at this address, or in the window alone.
    struct PageRef: Sendable {
        var inWebArea: Bool
        var url: URL?
    }

    /// The page holding `element`: its nearest web area (a frame's own, for a field in a frame), else
    /// the window's document.
    static func page(holding element: AXUIElement, window: AXUIElement?) -> PageRef {
        guard let area = AXPage.webArea(holding: element) else {
            return PageRef(inWebArea: false, url: window.flatMap(documentURL))
        }
        return PageRef(
            inWebArea: true, url: AXPage.rawURL(area).flatMap(URL.init(string:)) ?? window.flatMap(documentURL))
    }

    /// The attributes `FieldClassifier` and `TargetResolver` read. Never the field's value. `page`
    /// is given when the caller knows it, for a field next to another.
    static func snapshot(
        _ element: AXUIElement, pid: pid_t, bundleID: String, window: AXUIElement?, windowTitle: String?,
        page: PageRef? = nil
    ) -> FieldSnapshot {
        let page = page ?? self.page(holding: element, window: window)
        let label =
            self.element(element, kAXTitleUIElementAttribute).flatMap { text(of: $0) }
            ?? string(element, kAXDescriptionAttribute)
        let classes = (value(element, "AXDOMClassList") as? [String]) ?? []
        return FieldSnapshot(
            role: string(element, kAXRoleAttribute), subrole: string(element, kAXSubroleAttribute),
            title: string(element, kAXTitleAttribute), placeholder: string(element, kAXPlaceholderValueAttribute),
            label: label, domIdentifier: string(element, "AXDOMIdentifier"), domClasses: classes,
            // A web password input may show as a plain `AXTextField` (Claude's built-in browser,
            // spike 2026-12-01): its DOM type says what it is.
            domInputType: string(element, "AXDOMInputType"),
            frame: frame(element) ?? .zero, pid: pid, bundleID: bundleID, windowTitle: windowTitle,
            url: page.url, inWebArea: page.inWebArea)
    }

    /// What a label or a button says: its value, title or description, else the texts it holds (a
    /// web `<label>` is a group around its text).
    static func text(of element: AXUIElement) -> String? {
        for attribute in [kAXValueAttribute, kAXTitleAttribute, kAXDescriptionAttribute] {
            if let s = string(element, attribute) { return s }
        }
        let inside = elements(element, kAXChildrenAttribute).prefix(4).compactMap { string($0, kAXValueAttribute) }
        return inside.isEmpty ? nil : inside.joined(separator: " ")
    }

    /// The window's document (`AXDocument`), when it is a URL.
    static func documentURL(_ window: AXUIElement) -> URL? {
        string(window, kAXDocumentAttribute).flatMap(URL.init(string:))
    }

    /// Where to look for the next field: the web area holding `element`, else its window.
    static func scanRoot(_ element: AXUIElement, window: AXUIElement?) -> AXUIElement? {
        AXPage.webArea(holding: element) ?? window
    }

    /// One element of a walk, its role and children read in one message.
    struct Node {
        let element: AXUIElement
        let role: String?
        let subrole: String?
        let children: [AXUIElement]

        var isTextInput: Bool { FillDecision.isTextInput(role: role, subrole: subrole) }

        init(_ element: AXUIElement) {
            self.element = element
            let names = [kAXRoleAttribute, kAXSubroleAttribute, kAXChildrenAttribute] as CFArray
            var out: CFArray?
            // An attribute the element does not have comes back as an error value in its place.
            let status = AXUIElementCopyMultipleAttributeValues(element, names, [], &out)
            let values = status == .success ? (out as? [AnyObject]) ?? [] : []
            role = values.first as? String
            subrole = values.dropFirst().first as? String
            children = (values.dropFirst(2).first as? [AnyObject] ?? []).compactMap { item in
                CFGetTypeID(item) == AXUIElementGetTypeID() ? (item as! AXUIElement) : nil
            }
        }
    }

    /// Visits what is under `root`, itself included, nearest levels first. `visit` says whether to go
    /// into an element's children. False when `limit` elements or `seconds` ended the walk early.
    @discardableResult
    static func walk(_ root: AXUIElement, limit: Int, seconds: Double, visit: (Node) -> Bool) -> Bool {
        let end = ContinuousClock.now + .seconds(seconds)
        var queue = [root]
        var next = 0
        while next < queue.count {
            guard next < limit, ContinuousClock.now < end else { return false }
            let node = Node(queue[next])
            next += 1
            if visit(node) { queue.append(contentsOf: node.children) }
        }
        return true
    }

    /// The text input right below `frame` (AX coordinates) inside `root`, overlapping it
    /// horizontally: the password under a username, the code under a password. A bounded walk
    /// (600 nodes, 30 levels), so a huge page costs little.
    static func fieldBelow(_ element: AXUIElement, frame: CGRect, within root: AXUIElement?) -> AXUIElement? {
        guard let root, frame != .zero else { return nil }
        var queue: [(AXUIElement, Int)] = [(root, 0)]
        var visited = 0
        var best: (AXUIElement, CGFloat)?
        while !queue.isEmpty, visited < 600 {
            let (node, depth) = queue.removeFirst()
            visited += 1
            if isTextInput(node), !CFEqual(node, element), let f = self.frame(node),
                f.minY >= frame.maxY - 2, f.maxX > frame.minX, f.minX < frame.maxX, f.height > 0
            {
                let gap = f.minY - frame.maxY
                if gap < (best?.1 ?? .infinity) { best = (node, gap) }
                continue
            }
            if depth < 30 { queue.append(contentsOf: elements(node, kAXChildrenAttribute).map { ($0, depth + 1) }) }
        }
        return best?.0
    }
}
