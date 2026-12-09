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

    struct Signer {
        /// The code signing identifier (the bundle id for an app signed as shipped).
        var identifier: String?
        /// The signing team, only when the running code's signature is valid.
        var team: String?
    }

    /// The signing identity of the code running as `pid`, read from the kernel's view of the
    /// process (`SecCode`), never from the bundle on disk alone. The identifier read from the
    /// signature picks the entry of `allow` it claims to be; the running code is then checked
    /// against that entry's requirement (`codeRequirement`: Apple's anchor, the identifier, the
    /// entry's team in the leaf certificate). Only when that check passes is the team given: a
    /// self-made chain carrying an allowed team's name, an invalid signature or an app no entry
    /// names gives no team, which no allowed app matches.
    static func signer(pid: pid_t, allow: AgentAllowList) -> Signer {
        var code: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else {
            return Signer()
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return Signer() }
        var info: CFDictionary?
        guard
            SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                == errSecSuccess,
            let dict = info as? [String: Any], let identifier = dict[kSecCodeInfoIdentifier as String] as? String
        else { return Signer() }
        var requirement: SecRequirement?
        guard let entry = allow.entry(forIdentifier: identifier),
            let text = codeRequirement(identifier: identifier, teamID: entry.teamID),
            SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement,
            SecCodeCheckValidity(code, [], requirement) == errSecSuccess
        else { return Signer(identifier: identifier) }
        return Signer(identifier: identifier, team: entry.teamID)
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
