import CryptoKit
import Foundation

/// The maker of a known browser, by bundle id (`KnownBrowsers`).
public enum BrowserFamily: Sendable, Equatable {
    case safari, chrome, edge, brave, firefox, arc, opera, vivaldi, chromium
    /// A known browser with no name of its own for the app (Orion, Tor Browser, DuckDuckGo, Zen).
    case other

    /// Nil for an app that is no known browser.
    public init?(bundleID: String?) {
        guard let bundleID, KnownBrowsers.contains(bundleID) else { return nil }
        let id = bundleID.lowercased()
        self =
            if id.hasPrefix("com.apple.safari") { .safari }
            else if id.hasPrefix("com.google.chrome") { .chrome }
            else if id.hasPrefix("com.microsoft.edgemac") { .edge }
            else if id.hasPrefix("com.brave.browser") { .brave }
            else if id.hasPrefix("org.mozilla.") { .firefox }
            else if id == "company.thebrowser.browser" { .arc }
            else if id.hasPrefix("com.operasoftware.") { .opera }
            else if id == "com.vivaldi.vivaldi" { .vivaldi }
            else if id == "org.chromium.chromium" { .chromium }
            else { .other }
    }

    public var isChromium: Bool {
        switch self {
        case .chrome, .edge, .brave, .arc, .opera, .vivaldi, .chromium: true
        case .safari, .firefox, .other: false
        }
    }
}

/// A button of a browser's toolbar, as Accessibility names it.
public struct ToolbarButton: Sendable, Equatable {
    public var identifier: String?
    public var title: String?
    /// `AXDescription`.
    public var label: String?
    public var help: String?

    public init(identifier: String? = nil, title: String? = nil, label: String? = nil, help: String? = nil) {
        self.identifier = identifier
        self.title = title
        self.label = label
        self.help = help
    }
}

/// The profile a browser window belongs to, read from what the browser shows. It only orders the
/// logins: a wrong name would file the choices of two profiles together, so a doubt gives nil and
/// the browser alone is the context.
///
/// Chromium names a window "<page> - Google Chrome - <profile>" once there are two profiles, and
/// "<page> - Google Chrome" with one (`BrowserView::GetAccessibleWindowTitle`). The page writes the
/// start of that title, never what follows the browser's name. Arc shows the page's title alone, and
/// Safari puts the profile on a toolbar button.
public enum BrowserProfile {
    /// The name of the profile of the front window, nil when nothing says it for sure.
    public static func name(bundleID: String, windowTitle: String?, buttons: [ToolbarButton] = []) -> String? {
        guard let family = BrowserFamily(bundleID: bundleID) else { return nil }
        switch family {
        case .chrome, .edge, .brave, .vivaldi, .chromium, .opera:
            let title = clean(windowTitle ?? "")
            if isPrivate(title, family: family) { return nil }
            return fromTitle(title, family: family) ?? fromButtons(buttons)
        case .safari, .arc:
            return fromButtons(buttons)
        case .firefox, .other:
            return nil
        }
    }

    // MARK: Opaque id

    /// Longest id the app takes (`MAX_PROFILE_ID`, letters, digits, "-" and "_").
    public static let maxIDLength = 64
    /// Bytes of the random salt this Mac draws once and keeps.
    public static let saltLength = 32

    /// The id the app files this profile under: a salted hash, so it names nobody and means nothing
    /// on another Mac.
    public static func opaqueID(salt: Data, bundleID: String, name: String) -> String {
        var hash = SHA256()
        hash.update(data: salt)
        hash.update(data: Data(bundleID.lowercased().utf8))
        // Between the two, a byte neither can hold: ("a", "bc") and ("ab", "c") differ.
        hash.update(data: Data([0]))
        hash.update(data: Data(name.utf8))
        let hex = hash.finalize().map { byte in (byte < 16 ? "0" : "") + String(byte, radix: 16) }.joined()
        return String(hex.prefix(maxIDLength))
    }

    // MARK: Window title

    /// " - ", or an en or em dash in its place in some languages.
    private static let separators = [" - ", " \u{2013} ", " \u{2014} "]

    private static func fromTitle(_ title: String, family: BrowserFamily) -> String? {
        let parts = split(title)
        let names = appNames(family)
        guard let at = parts.lastIndex(where: { names.contains($0) }) else { return nil }
        if at < parts.count - 1 {
            return checked(parts[(at + 1)...].joined(separator: " - "))
        }
        // Edge may put the profile before its own name. A page's title can end the same way, so only
        // the names Edge gives by itself count.
        guard family == .edge, at >= 2 else { return nil }
        return isDefaultName(parts[at - 1]) ? parts[at - 1] : nil
    }

    private static func split(_ title: String) -> [String] {
        var text = title
        for separator in separators { text = text.replacingOccurrences(of: separator, with: "\u{1F}") }
        return text.split(separator: "\u{1F}", omittingEmptySubsequences: true).map { $0.trimmingCharacters(in: .whitespaces) }
    }

    /// Edge writes a zero width space in its own name, and pages put marks in their titles.
    private static func clean(_ title: String) -> String {
        String(title.unicodeScalars.filter { !$0.properties.isDefaultIgnorableCodePoint }.map(Character.init))
    }

    private static func appNames(_ family: BrowserFamily) -> Set<String> {
        let base: [String]
        switch family {
        case .chrome: base = ["Google Chrome"]
        case .edge: base = ["Microsoft Edge"]
        case .brave: base = ["Brave", "Brave Browser"]
        case .vivaldi: base = ["Vivaldi"]
        case .chromium: base = ["Chromium"]
        case .opera: base = ["Opera", "Opera GX"]
        default: base = []
        }
        return Set(base.flatMap { name in [name] + ["Beta", "Dev", "Canary", "Nightly"].map { "\(name) \($0)" } })
    }

    /// A private or guest window ends with the browser's name and a word in brackets:
    /// "Google Chrome (Incognito)".
    private static func isPrivate(_ title: String, family: BrowserFamily) -> Bool {
        guard let last = split(title).last, last.hasSuffix(")") else { return false }
        return appNames(family).contains { last.hasPrefix($0 + " (") }
    }

    /// "Personal", "Work", "Profile 1", as Edge names a profile nobody renamed.
    private static func isDefaultName(_ name: String) -> Bool {
        if ["Personal", "Work", "Personnel", "Professionnel", "Travail"].contains(name) { return true }
        let words = name.split(separator: " ")
        return words.count == 2 && ["Profile", "Profil"].contains(words[0]) && words[1].allSatisfy(\.isNumber)
    }

    // MARK: Profile button

    /// The one profile the buttons name. Two different names: none.
    private static func fromButtons(_ buttons: [ToolbarButton]) -> String? {
        var found: Set<String> = []
        for button in buttons {
            if let name = profileName(of: button) { found.insert(name) }
        }
        return found.count == 1 ? found.first : nil
    }

    /// "Work" out of "Profile: Work", "Work, profile", "Work profile" or "Profil Travail"; the whole
    /// text of a button whose identifier says it is the profile's.
    static func profileName(of button: ToolbarButton) -> String? {
        let known = button.identifier?.lowercased().contains("profile") == true
        for raw in [button.label, button.title, button.help].compactMap({ $0 }) {
            let text = clean(raw).trimmingCharacters(in: .whitespacesAndNewlines)
            if let name = strip(text) { return checked(name) }
        }
        guard known else { return nil }
        return [button.title, button.label].compactMap { $0 }.lazy.compactMap { checked(clean($0)) }.first
    }

    private static let profileWords = ["profile", "profil", "perfil", "profilo"]

    /// `text` without the word "profile" at one of its ends, nil when it is not there.
    private static func strip(_ text: String) -> String? {
        let lowered = text.lowercased()
        // Lowercasing may change the length of a few letters: then the text is left alone.
        guard lowered.count == text.count else { return nil }
        for word in profileWords {
            for head in ["\(word) : ", "\(word)\u{A0}: ", "\(word): ", "\(word), "] where lowered.hasPrefix(head) {
                return String(text.dropFirst(head.count))
            }
            for tail in [", \(word)", " (\(word))"] where lowered.hasSuffix(tail) {
                return String(text.dropLast(tail.count))
            }
        }
        // English puts the word after the name, the other languages before it.
        if lowered.hasSuffix(" profile") { return String(text.dropLast(" profile".count)) }
        for word in ["profil", "perfil", "profilo"] where lowered.hasPrefix(word + " ") {
            return String(text.dropFirst(word.count + 1))
        }
        return nil
    }

    // MARK: Checks

    /// Longest name the app takes (`MAX_PROFILE_NAME`).
    static let maxNameLength = 64

    /// A name the app takes and that names one profile, trimmed.
    private static func checked(_ raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= maxNameLength,
            !name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
            !generic.contains(name.lowercased().folding(options: .diacriticInsensitive, locale: nil))
        else { return nil }
        return name
    }

    /// What a profile button says when it names nobody: the menu itself, a private or guest window.
    private static let generic: Set<String> = [
        "profile", "profiles", "profil", "profils", "perfil", "perfiles", "profilo", "profili", "you", "vous", "toi",
        "manage", "manage profiles", "gerer les profils", "switch", "change", "changer de", "picture", "menu",
        "incognito", "guest", "invite", "navigation privee", "private", "private browsing", "inprivate", "new", "nouveau",
    ]
}
