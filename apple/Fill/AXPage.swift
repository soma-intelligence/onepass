import AppKit
import ApplicationServices
import FillKit
import Security

/// One input of the page an agent fill may write: its element, what it reads like, and the item
/// field it takes (`username`, `password`, `totp`; `cardholder`, `number`, `exp_month`,
/// `exp_year`, `cvv`), nil for none.
struct AXFieldRef {
    let element: AXUIElement
    let snapshot: FieldSnapshot
    let field: String?
}

/// The frontmost app's web page as an agent fill sees it, through Accessibility only (spec
/// 2026-12-01-agent-fill-missions-design, 5.1). The page is the web area holding the focused
/// element of the frontmost app, found by walking up `AXParent`; never a web area picked out of
/// the tree, which stays readable while the pane is hidden. Values are written through the
/// `kAXValueAttribute` setter alone and never read back (Chromium answers an empty value after a
/// set, spike 2026-12-01). Blocking reads, each bounded by `AX.timeout`: call off the main thread.
struct AXPage: Sendable {
    /// Upper bounds of the tree walks: a login page is small, a huge page costs little.
    static let maxNodes = 4000
    static let maxDepth = 80
    static let maxParents = 60

    // MARK: The page

    /// The frontmost app (never the helper), its signing identity, and the web area holding its
    /// focused element. The area is nil when the focus is not inside one: the probe then answers
    /// `no_page_url` (spec 5.1, step 5). The URL goes raw to `agentProbe`, which decides. An app
    /// that `allow` does not let drive a fill is never touched: no `AXManualAccessibility`, no
    /// tree read.
    func snapshot(requestedURL: String, allow: AgentAllowList) -> (AgentProbeInput, AXUIElement?) {
        guard let pid = Self.frontmostPID() else {
            return (AgentProbeInput(frontBundleID: "", frontTeamID: nil, webArea: nil, requestedURL: requestedURL), nil)
        }
        let signer = Self.signer(pid: pid, allow: allow)
        let bundleID = signer.identifier ?? NSRunningApplication(processIdentifier: pid)?.bundleIdentifier ?? ""
        guard allow.allows(bundleID: bundleID, teamID: signer.team), !KnownBrowsers.contains(bundleID) else {
            return (
                AgentProbeInput(frontBundleID: bundleID, frontTeamID: signer.team, webArea: nil, requestedURL: requestedURL),
                nil
            )
        }
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        // Electron builds its web tree for assistive apps only once asked.
        AXUIElementSetAttributeValue(app, "AXManualAccessibility" as CFString, kCFBooleanTrue)
        guard let focused = AX.element(app, kAXFocusedUIElementAttribute), let area = Self.webArea(holding: focused)
        else {
            return (
                AgentProbeInput(frontBundleID: bundleID, frontTeamID: signer.team, webArea: nil, requestedURL: requestedURL),
                nil
            )
        }
        let snapshot = WebAreaSnapshot(
            url: Self.rawURL(area), title: AX.string(area, kAXTitleAttribute) ?? "", containsFocus: true)
        return (
            AgentProbeInput(frontBundleID: bundleID, frontTeamID: signer.team, webArea: snapshot, requestedURL: requestedURL),
            area
        )
    }

    /// The re-check of a fill: the web area holding the focus of `pid`, with its raw `AXURL`,
    /// only while `pid` is still the frontmost app. No signature check and no `AXManualAccessibility`
    /// set: the probe did both, and the pid is pinned since. Nil when `pid` left the front or its
    /// focus is in no web area.
    func focusedArea(pid: pid_t) -> (area: AXUIElement, url: String?)? {
        guard Self.frontmostPID() == pid else { return nil }
        let app = AXUIElementCreateApplication(pid)
        AX.limitTimeout(app)
        guard let focused = AX.element(app, kAXFocusedUIElementAttribute), let area = Self.webArea(holding: focused)
        else { return nil }
        return (area, Self.rawURL(area))
    }

    /// The frontmost app's pid, never the helper's (as `FocusWatcher.frontmostPID`, readable off
    /// the main thread).
    static func frontmostPID() -> pid_t? {
        guard let app = NSWorkspace.shared.frontmostApplication,
            app.processIdentifier != ProcessInfo.processInfo.processIdentifier
        else { return nil }
        return app.processIdentifier
    }

    /// The web area `element` sits in, walking up `AXParent` (the element itself when it is one).
    static func webArea(holding element: AXUIElement) -> AXUIElement? {
        var current: AXUIElement? = element
        for _ in 0..<maxParents {
            guard let node = current else { return nil }
            if AX.string(node, kAXRoleAttribute) == "AXWebArea" { return node }
            current = AX.element(node, kAXParentAttribute)
        }
        return nil
    }

    /// `AXURL` as the page gives it, a URL or a string; nil when absent.
    static func rawURL(_ area: AXUIElement) -> String? {
        guard let raw = AX.value(area, kAXURLAttribute) else { return nil }
        if let url = raw as? URL { return url.absoluteString }
        return raw as? String
    }

    /// The window of `area`, by `AXWindow` (the web area of a pane belongs to its app window).
    static func window(of area: AXUIElement) -> AXUIElement? {
        AX.element(area, kAXWindowAttribute)
    }

    /// The handle the probe sends and the fill job brings back: process, window and web area, as
    /// `<pid>:<window hash>:<area hash>`. Two reads of the same element hash alike (`CFHash`
    /// follows `CFEqual`); another window or web area gives another handle. Nil without a pid.
    static func handle(of area: AXUIElement) -> String? {
        var pid: pid_t = 0
        guard AXUIElementGetPid(area, &pid) == .success, pid > 0 else { return nil }
        let window = window(of: area).map { String(CFHash($0)) } ?? "0"
        return "\(pid):\(window):\(CFHash(area))"
    }

    /// The process `area` belongs to.
    static func pid(of area: AXUIElement) -> pid_t? {
        var pid: pid_t = 0
        return AXUIElementGetPid(area, &pid) == .success && pid > 0 ? pid : nil
    }

    // MARK: Signing identity

    /// The signing identity of the code running as `pid`, read from the kernel's view of the
    /// process (`SecCode`), never from the bundle on disk alone. An invalid signature gives no team,
    /// which no allowed app matches. The chain has to end at Apple: a certificate anyone makes can
    /// name any team.
    static func signer(pid: pid_t) -> CodeSigner {
        guard let code = runningCode(pid: pid) else { return CodeSigner() }
        return signer(of: code)
    }

    /// The same for an agent's fill: the identifier read from the signature picks the entry of
    /// `allow` it claims to be, and the running code is then checked against that entry's
    /// requirement (`codeRequirement`: Apple's anchor, the identifier, the entry's team in the leaf
    /// certificate). Without that match no team is given, which no allowed app matches.
    static func signer(pid: pid_t, allow: AgentAllowList) -> CodeSigner {
        guard let code = runningCode(pid: pid) else { return CodeSigner() }
        let found = signer(of: code)
        guard let identifier = found.identifier, let entry = allow.entry(forIdentifier: identifier),
            let requirement = codeRequirement(identifier: identifier, teamID: entry.teamID), meets(code, requirement)
        else { return CodeSigner(identifier: found.identifier, isApple: found.isApple) }
        return CodeSigner(identifier: identifier, team: entry.teamID, isApple: found.isApple)
    }

    private static func runningCode(pid: pid_t) -> SecCode? {
        var code: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        return SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess ? code : nil
    }

    /// Whether the signature of the running `code` is valid and satisfies `requirement`.
    private static func meets(_ code: SecCode, _ requirement: String) -> Bool {
        var parsed: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &parsed) == errSecSuccess, let parsed
        else { return false }
        return SecCodeCheckValidity(code, [], parsed) == errSecSuccess
    }

    private static func signer(of code: SecCode) -> CodeSigner {
        guard meets(code, "anchor apple generic") else { return CodeSigner() }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return CodeSigner() }
        var info: CFDictionary?
        guard
            SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                == errSecSuccess,
            let dict = info as? [String: Any]
        else { return CodeSigner() }
        return CodeSigner(
            identifier: dict[kSecCodeInfoIdentifier as String] as? String,
            team: dict[kSecCodeInfoTeamIdentifier as String] as? String, isApple: meets(code, "anchor apple"))
    }

    // MARK: Fields

    /// The text inputs of `area` in document order, each with the item field it takes. Login:
    /// the first password (by role, subrole or `AXDOMInputType`, `FieldClassifier`), the plain
    /// field right before it as the username, a one-time code field; with no password on the
    /// page (an identifier-first sign-in), the field that reads like an email or a username. A
    /// card: the fields its names read like. Inputs with no size on screen are left out.
    func fields(in area: AXUIElement) -> [AXFieldRef] {
        guard let pid = Self.pid(of: area) else { return [] }
        let bundleID = NSRunningApplication(processIdentifier: pid)?.bundleIdentifier ?? ""
        let window = Self.window(of: area)
        let shown = Self.walk(area, where: { AX.isTextInput($0) }).compactMap { element -> (AXUIElement, FieldSnapshot)? in
            let s = AX.snapshot(element, pid: pid, bundleID: bundleID, window: window, windowTitle: nil)
            return s.frame.width > 0 && s.frame.height > 0 ? (element, s) : nil
        }
        let elements = shown.map(\.0)
        let snapshots = shown.map(\.1)
        var fields = [String?](repeating: nil, count: snapshots.count)
        let password = snapshots.firstIndex { FieldClassifier.kind($0, above: nil) == .password }
        if let password {
            fields[password] = "password"
            if password > 0,
                FieldClassifier.kind(snapshots[password - 1], above: nil, below: snapshots[password]) == .username
            {
                fields[password - 1] = "username"
            }
        } else if let user = snapshots.firstIndex(where: Self.readsLikeUsername) {
            fields[user] = "username"
        }
        if let code = snapshots.indices.first(where: {
            fields[$0] == nil && FieldClassifier.kind(snapshots[$0], above: nil) == .oneTimeCode
        }) {
            fields[code] = "totp"
        }
        // Card fields, among the inputs no login field took.
        for i in snapshots.indices where fields[i] == nil {
            if let card = Self.cardField(snapshots[i]), !fields.contains(card) { fields[i] = card }
        }
        return snapshots.indices.map { AXFieldRef(element: elements[$0], snapshot: snapshots[$0], field: fields[$0]) }
    }

    /// Writes `value` into `f` by the `kAXValueAttribute` setter. True when the setter took it;
    /// the value is never read back. No focus move, no typed key, no clipboard.
    func set(_ f: AXFieldRef, _ value: SecretBuffer) -> Bool {
        var settable: DarwinBoolean = false
        guard AXUIElementIsAttributeSettable(f.element, kAXValueAttribute as CFString, &settable) == .success,
            settable.boolValue
        else { return false }
        let status = value.withValue { text in
            AXUIElementSetAttributeValue(f.element, kAXValueAttribute as CFString, text as CFString)
        }
        return status == .success
    }

    /// Presses `button` (`AXPress`).
    func press(_ button: AXUIElement) -> Bool {
        AXUIElementPerformAction(button, kAXPressAction as CFString) == .success
    }

    /// The sign-in button of `area` at or below `field`: a button whose title, description or
    /// DOM id reads like signing in (never one that creates an account or pays), the nearest
    /// below the field. Nil when none reads so: nothing is pressed on a guess.
    func submitButton(in area: AXUIElement, below field: AXFieldRef) -> AXUIElement? {
        let top = field.snapshot.frame.minY - 4
        var best: (AXUIElement, CGFloat)?
        for button in Self.walk(area, where: { AX.string($0, kAXRoleAttribute) == kAXButtonRole as String }) {
            let words = [kAXTitleAttribute, kAXDescriptionAttribute, "AXDOMIdentifier"]
                .compactMap { AX.string(button, $0) }
            guard Self.readsLikeSignIn(words), let frame = AX.frame(button), frame.height > 0, frame.minY >= top
            else { continue }
            let gap = frame.minY - top
            if gap < (best?.1 ?? .infinity) { best = (button, gap) }
        }
        return best?.0
    }

    // MARK: Reading names

    /// Lowercased letters and digits only: `Card-Number`, `card_number` and `cardNumber` read alike.
    static func compact(_ s: String) -> String {
        String(s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }.map(Character.init))
    }

    static let signInWords = ["signin", "login", "logon", "connexion", "seconnecter", "continue", "continuer",
        "next", "suivant", "submit", "valider"]
    static let notSignInWords = ["signup", "register", "create", "inscri", "pay", "buy", "order", "subscribe"]

    static func readsLikeSignIn(_ words: [String]) -> Bool {
        let all = words.map(compact)
        guard !all.contains(where: { w in notSignInWords.contains { w.contains($0) } }) else { return false }
        return all.contains { w in signInWords.contains { w.contains($0) } }
    }

    /// A plain text field named like an email or a username (identifier-first sign-in).
    static func readsLikeUsername(_ s: FieldSnapshot) -> Bool {
        guard s.role == kAXTextFieldRole as String else { return false }
        if s.domInputType?.lowercased() == "email" { return true }
        let names = ([s.domIdentifier, s.label, s.placeholder].compactMap { $0 } + s.domClasses).map(compact)
        return names.contains { n in ["email", "username", "login", "userid", "identifier"].contains { n.contains($0) } }
    }

    /// The card field `s` reads like, by its DOM id, classes, label and placeholder.
    static func cardField(_ s: FieldSnapshot) -> String? {
        let names = ([s.domIdentifier, s.label, s.placeholder].compactMap { $0 } + s.domClasses).map(compact)
        func any(_ keys: [String]) -> Bool { names.contains { n in keys.contains { n.contains($0) } } }
        if any(["cvv", "cvc", "csc", "securitycode", "cryptogramme"]) { return "cvv" }
        if any(["cardnumber", "ccnumber", "numerodecarte", "numerocarte"]) { return "number" }
        if any(["expmonth", "expirymonth", "expirationmonth", "ccmonth"]) { return "exp_month" }
        if any(["expyear", "expiryyear", "expirationyear", "ccyear"]) { return "exp_year" }
        if any(["cardholder", "nameoncard", "ccname", "titulaire"]) { return "cardholder" }
        return nil
    }

    // MARK: Walking

    /// The elements under `root` (itself included) that pass `keep`, in document order (depth
    /// first), within `maxNodes` and `maxDepth`. A kept element's children are not visited. A web
    /// area nested under `root` (an iframe) is entered only when it is on the HTTPS origin of
    /// `root` (`nestedWebAreaMayBeFilled`): a third-party, `data:` or `about:blank` frame is
    /// skipped whole, its fields and buttons never seen.
    static func walk(_ root: AXUIElement, where keep: (AXUIElement) -> Bool) -> [AXUIElement] {
        let pageURL = rawURL(root)
        var found: [AXUIElement] = []
        var stack: [(AXUIElement, Int)] = [(root, 0)]
        var visited = 0
        while let (node, depth) = stack.popLast(), visited < maxNodes {
            visited += 1
            if depth > 0, AX.string(node, kAXRoleAttribute) == "AXWebArea",
                !nestedWebAreaMayBeFilled(pageURL: pageURL, frameURL: rawURL(node))
            {
                continue
            }
            if keep(node) {
                found.append(node)
                continue
            }
            guard depth < maxDepth else { continue }
            // Reversed onto the stack, so the first child comes off first.
            stack.append(contentsOf: AX.elements(node, kAXChildrenAttribute).reversed().map { ($0, depth + 1) })
        }
        return found
    }
}

/// What stands around a field the helper may fill, read off the main thread each time a login is
/// offered, and again before each value: whose logins the field may be offered, from which browser
/// profile, and the account the page says it is for.
struct FieldPlace: Sendable {
    let access: WebAccess
    let target: FillTarget
    let front: FrontContext
    /// The one address shown next to the field. It leaves the helper as a salted hash, to order the
    /// logins: never logged, never kept past the request.
    let shown: String?

    /// The place of `context`'s field, for a value of `kind`.
    @MainActor static func read(_ context: FieldContext, kind: FieldKind, answers: WebAppAnswers) async -> FieldPlace {
        let input = Unchecked(value: (context.element, context.window, context.snapshot, context.pid))
        let salt = FillSettings.profileSalt
        return await AX.offMain {
            let (element, window, snapshot, pid) = input.value
            let place = locate(element, window: window, snapshot: snapshot, pid: pid, answers: answers)
            let title = window.flatMap { AX.string($0, kAXTitleAttribute) }
            // A username is what the person is about to choose: only the steps after it name an account.
            let asks = kind == .password || kind == .oneTimeCode
            return FieldPlace(
                access: place.access, target: place.target,
                front: FrontContext.read(bundleID: snapshot.bundleID, window: window, title: title, salt: salt),
                shown: asks ? element.flatMap { shownAddress(near: $0) } : nil)
        }.value
    }

    /// The target of the element focused in `pid` now: its page, its app's signature and the
    /// answers, all read again. Nil when nothing is focused there, or `pid` left the front.
    @MainActor static func current(pid: pid_t, bundleID: String, answers: WebAppAnswers) async -> FillTarget? {
        await AX.offMain {
            guard AXPage.frontmostPID() == pid else { return nil }
            let app = AXUIElementCreateApplication(pid)
            AX.limitTimeout(app)
            let window = AX.element(app, kAXFocusedWindowAttribute)
            let element = AX.element(app, kAXFocusedUIElementAttribute)
            guard element != nil || window != nil else { return nil }
            let snapshot = FieldSnapshot(pid: pid, bundleID: bundleID)
            return locate(element, window: window, snapshot: snapshot, pid: pid, answers: answers).target
        }.value
    }

    /// The page is read now, not when the field took the focus: a page may load another in place.
    private static func locate(
        _ element: AXUIElement?, window: AXUIElement?, snapshot: FieldSnapshot, pid: pid_t, answers: WebAppAnswers
    ) -> (access: WebAccess, target: FillTarget) {
        var field = snapshot
        let page = element.map { AX.page(holding: $0, window: window) }
            ?? AX.PageRef(inWebArea: false, url: window.flatMap(AX.documentURL))
        field.url = page.url
        field.inWebArea = page.inWebArea
        field.windowTitle = window.flatMap { AX.string($0, kAXTitleAttribute) } ?? snapshot.windowTitle
        // The signature counts next to a web address alone: a native window skips its cost.
        let onWeb = ["https", "http"].contains(page.url?.scheme?.lowercased())
        let signer = onWeb ? AXPage.signer(pid: pid) : nil
        let access = TargetResolver.access(for: field, signer: signer, answers: answers)
        return (access, TargetResolver.target(for: field, access: access))
    }

    /// The parts of a page that speak of the site, never of the person signing in.
    private static let asides: Set<String> = [
        "AXLandmarkContentInfo", "AXLandmarkNavigation", "AXLandmarkComplementary",
    ]

    /// What a page makes of the account it signs in: Google a button, others a link that changes it.
    private static let pressed: Set<String> = [
        kAXButtonRole as String, kAXPopUpButtonRole as String, kAXMenuButtonRole as String, "AXLink",
    ]

    /// The one address the page of `field` shows near it (`ShownAddress`). Nil outside a web page, and
    /// when the walk was cut short: a second address may stand in the part not read.
    private static func shownAddress(near field: AXUIElement) -> String? {
        guard let area = AXPage.webArea(holding: field), let frame = AX.frame(field), frame.height > 0 else { return nil }
        var texts: [ShownText] = []
        let whole = AX.walk(area, limit: 1500, seconds: 0.7) { node in
            if let subrole = node.subrole, asides.contains(subrole) { return false }
            let isField = node.isTextInput
            let said: [String?]
            if isField {
                guard !CFEqual(node.element, field), !isSecret(node) else { return false }
                said = [AX.string(node.element, kAXValueAttribute)]
            } else if node.role == kAXStaticTextRole as String {
                said = [AX.string(node.element, kAXValueAttribute)]
            } else if let role = node.role, pressed.contains(role) {
                // A link that writes to an address names the site's own.
                if (AX.value(node.element, kAXURLAttribute) as? URL)?.scheme?.lowercased() == "mailto" { return false }
                said = [AX.string(node.element, kAXTitleAttribute), AX.string(node.element, kAXDescriptionAttribute)]
            } else {
                return true
            }
            let found = said.compactMap { $0 }.filter { $0.contains("@") }
            if !found.isEmpty, let spot = AX.frame(node.element) {
                texts += found.map { ShownText($0, frame: spot, isField: isField) }
            }
            // The text of a button is its own title again.
            return !isField && said.allSatisfy { $0 == nil }
        }
        return whole ? ShownAddress.near(field: frame, in: texts) : nil
    }

    /// Whether the value of an input stays unread: a password, shown or not.
    private static func isSecret(_ node: AX.Node) -> Bool {
        let input = AX.snapshot(
            node.element, pid: 0, bundleID: "", window: nil, windowTitle: nil,
            page: AX.PageRef(inWebArea: true, url: nil))
        return FieldClassifier.kind(input, above: nil) == .password
    }
}

/// The app in front and, for a browser, the profile of its window. The app keeps the choices of each
/// apart; the profile goes as a salted hash, not by its name.
struct FrontContext: Sendable, Equatable {
    /// Nil for an app that is no browser.
    var browser: BrowserFamily?
    var profileID: String?

    static func read(bundleID: String, window: AXUIElement?, title: String?, salt: Data?) -> FrontContext {
        guard let browser = BrowserFamily(bundleID: bundleID) else { return FrontContext() }
        var name = BrowserProfile.name(bundleID: bundleID, windowTitle: title)
        if name == nil, let window, browser != .firefox, browser != .other {
            name = BrowserProfile.name(bundleID: bundleID, windowTitle: title, buttons: toolbarButtons(of: window))
        }
        return FrontContext(
            browser: browser,
            profileID: name.flatMap { name in
                salt.map { BrowserProfile.opaqueID(salt: $0, bundleID: bundleID, name: name) }
            })
    }

    /// The buttons of the window around its page.
    private static func toolbarButtons(of window: AXUIElement) -> [ToolbarButton] {
        var buttons: [ToolbarButton] = []
        let roles = [kAXButtonRole, kAXPopUpButtonRole, kAXMenuButtonRole] as [String]
        AX.walk(window, limit: 400, seconds: 0.3) { node in
            guard let role = node.role, role != "AXWebArea" else { return false }
            guard roles.contains(role) else { return true }
            buttons.append(
                ToolbarButton(
                    identifier: AX.string(node.element, kAXIdentifierAttribute),
                    title: AX.string(node.element, kAXTitleAttribute),
                    label: AX.string(node.element, kAXDescriptionAttribute),
                    help: AX.string(node.element, kAXHelpAttribute)))
            return false
        }
        return buttons
    }
}
