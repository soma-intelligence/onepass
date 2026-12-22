import Foundation

/// What shows around a field, read once by the helper: the rest of its web page, else of its window.
public struct FieldSurroundings: Sendable, Equatable {
    /// The other text inputs shown there.
    public var others: [FieldSnapshot]
    /// The titles of the buttons shown there.
    public var buttons: [String]
    /// The title of the web page.
    public var pageTitle: String?

    public init(others: [FieldSnapshot] = [], buttons: [String] = [], pageTitle: String? = nil) {
        self.others = others
        self.buttons = buttons
        self.pageTitle = pageTitle
    }
}

/// The identifier step of a sign-in: an email or a username asked for alone, with the password on
/// the next page (accounts.google.com, login.microsoftonline.com). No password field names it, so
/// the field's own words and what stands around it have to: a lone email field is a newsletter more
/// often than a sign-in.
public enum SignInStep {
    /// Whether `f` asks for the identifier of a sign-in, alone.
    public static func isIdentifier(_ f: FieldSnapshot, around: FieldSurroundings) -> Bool {
        guard mayBeIdentifier(f) else { return false }
        let evidence = evidence(f)
        let others = around.others.filter { !isNeverLogin($0) }
        let passwords = others.filter(FieldClassifier.isPassword)
        // Two passwords are a sign-up or a change of password, any other field a longer form.
        guard passwords.count <= 1, passwords.count == others.count else { return false }
        let place = Place(f, around)
        if place.signsUp, !place.signsIn { return false }
        return passwords.count == 1 || evidence == .strong || place.signsIn
    }

    /// Whether `f` says enough by itself for what stands around it to be worth reading.
    public static func mayBeIdentifier(_ f: FieldSnapshot) -> Bool {
        guard f.role == "AXTextField" || f.role == "AXComboBox", takesIdentifier(f), !isNeverLogin(f) else {
            return false
        }
        // A browser's own fields (the address bar, find in page) are not the page's.
        if KnownBrowsers.contains(f.bundleID), !f.inWebArea { return false }
        let evidence = evidence(f)
        return evidence == .strong || (evidence == .weak && f.role == "AXTextField")
    }

    /// A field that never takes a login, whatever stands around it: a search box, a chat input, an
    /// address bar, a newsletter.
    public static func isNeverLogin(_ f: FieldSnapshot) -> Bool {
        if f.role == "AXSearchField" || f.subrole == "AXSearchField" || f.role == "AXTextArea" { return true }
        if let type = inputType(f), neverTypes.contains(type) { return true }
        if f.domIdentifier?.lowercased() == "q" { return true }
        if f.domClasses.contains(where: { holds(FieldClassifier.words($0), neverClasses) }) { return true }
        return names(f).contains { name in
            let words = FieldClassifier.words(name)
            if holds(words, neverWords) || neverCJK.contains(where: name.contains) { return true }
            // "Your email, we will send you a message" still asks for the email.
            return holds(words, writingWords) && !holds(words, usernameWords) && !holds(words, emailWords)
        }
    }

    // MARK: The field

    enum Evidence { case none, weak, strong }

    /// Strong: it says username, account id, or "email or phone", which only a sign-in asks.
    /// Weak: it says email and no more.
    static func evidence(_ f: FieldSnapshot) -> Evidence {
        if let id = f.domIdentifier, holds(FieldClassifier.words(id), identifierIDs) { return .strong }
        var email = inputType(f) == "email"
        for name in [f.label, f.placeholder, f.title].compactMap({ $0 }) {
            let words = FieldClassifier.words(name)
            // A sentence is help, not the name of a field.
            guard words.count <= maxWords else { continue }
            if holds(words, usernameWords) || usernameCJK.contains(where: name.contains) { return .strong }
            guard holds(words, emailWords) || emailCJK.contains(where: name.contains) else { continue }
            if holds(words, phoneWords) { return .strong }
            email = true
        }
        if let id = f.domIdentifier, holds(FieldClassifier.words(id), emailWords) { email = true }
        return email ? .weak : .none
    }

    static let maxWords = 12

    private static func names(_ f: FieldSnapshot) -> [String] {
        [f.domIdentifier, f.label, f.placeholder, f.title].compactMap { $0 }
    }

    private static func inputType(_ f: FieldSnapshot) -> String? {
        f.domInputType?.trimmingCharacters(in: .whitespaces).lowercased()
    }

    private static func takesIdentifier(_ f: FieldSnapshot) -> Bool {
        guard let type = inputType(f), !type.isEmpty else { return true }
        return ["text", "email", "tel"].contains(type)
    }

    // MARK: The place

    /// What the page or the window is for, by its address, its titles and its buttons.
    private struct Place {
        var signsIn = false
        var signsUp = false

        init(_ f: FieldSnapshot, _ around: FieldSurroundings) {
            // The window of a web page may name another page: a browser's shows the front tab, the
            // same page, an app's its own title.
            let titles = [around.pageTitle, f.windowTitle].compactMap { $0 }
            for title in titles {
                let words = FieldClassifier.words(title)
                if holds(words, signInWords) || signInCJK.contains(where: title.contains) { signsIn = true }
                if holds(words, signUpWords) { signsUp = true }
            }
            if f.inWebArea, let url = f.url {
                let host = (url.host()?.lowercased() ?? "").split(separator: ".").map(String.init)
                // The name of the site (its last two labels) says nothing of the page.
                let hostWords = host.dropLast(2).flatMap(FieldClassifier.words)
                let pathWords = FieldClassifier.words(url.path())
                if holds(hostWords, signInWords + signInHosts) || (host.count > 2 && host.first == "id") { signsIn = true }
                if holds(pathWords, signInWords + signInPaths) { signsIn = true }
                if holds(pathWords, signUpWords) { signsUp = true }
            }
            let buttons = around.buttons.map(FieldClassifier.words)
            if buttons.contains(where: { holds($0, signInWords) }) || around.buttons.contains(where: { b in signInCJK.contains(where: b.contains) }) {
                signsIn = true
            }
            if buttons.contains(where: { $0.count == 1 && nextWords.contains($0[0]) }),
                !buttons.contains(where: { holds($0, subscribeWords) })
            {
                signsIn = true
            }
        }
    }

    /// Whether one of `sequences` sits in `words`, whole words in a row.
    private static func holds(_ words: [String], _ sequences: [[String]]) -> Bool {
        sequences.contains { FieldClassifier.containsSequence(words, $0) }
    }

    // MARK: Words, lowercase and without accents, in the languages the apps speak

    private static func list(_ phrases: String...) -> [[String]] { phrases.map { $0.split(separator: " ").map(String.init) } }

    private static let identifierIDs = list(
        "identifier", "username", "user name", "userid", "user id", "user email", "login", "loginfmt", "signin",
        "account name", "apple id", "identifiant", "usuario", "utente", "benutzername")
    private static let usernameWords = list(
        "username", "user name", "userid", "user id", "login", "account name", "apple id", "apple account",
        "nom d utilisateur", "nom utilisateur", "identifiant", "compte apple", "nombre de usuario", "usuario",
        "nome utente", "id utente", "benutzername")
    private static let emailWords = list("email", "e mail", "mail", "courriel", "correo", "posta elettronica")
    /// Next to "email": only a sign-in takes the one or the other.
    private static let phoneWords = list("phone", "mobile", "telephone", "telefono", "telefonnummer", "skype")
    private static let usernameCJK = ["用户名", "账号", "帐号", "사용자 이름", "아이디"]
    private static let emailCJK = ["邮箱", "电子邮件", "이메일"]

    private static let neverTypes: Set<String> = [
        "search", "url", "date", "datetime-local", "month", "week", "time", "color", "range", "file",
    ]
    private static let neverClasses = list("search", "omnibox", "urlbar", "chat", "composer", "newsletter")
    private static let neverWords = list(
        "search", "searchbox", "recherche", "rechercher", "chercher", "buscar", "busqueda", "cerca", "cercare", "ricerca",
        "suche", "suchen", "query", "omnibox", "urlbar", "url", "address bar", "address and search", "barre d adresse",
        "barra de direcciones", "barra degli indirizzi", "adressleiste", "newsletter", "subscribe", "abonne toi",
        "abonnez vous", "s abonner", "suscribete", "iscriviti alla", "captcha", "filter", "filtrer", "filtrar", "coupon")
    /// Where the person writes to someone, or to an assistant.
    private static let writingWords = list(
        "message", "messages", "mensaje", "messaggio", "nachricht", "chat", "prompt", "composer", "compose", "comment",
        "commentaire", "comentario", "commento", "reply", "repondre", "responder", "rispondi", "ask", "question",
        "pregunta", "domanda", "subject", "objet", "note")
    private static let neverCJK = ["搜索", "搜尋", "검색", "地址栏", "주소창"]

    private static let signInWords = list(
        "login", "signin", "sign in", "log in", "logon", "log on", "sign on", "sso", "connexion", "se connecter",
        "connectez vous", "connecte toi", "s identifier", "identifiez vous", "identifie toi", "iniciar sesion",
        "inicia sesion", "inicio de sesion", "accedi", "accesso", "anmelden", "anmeldung", "einloggen")
    private static let signInCJK = ["登录", "登錄", "登入", "로그인"]
    private static let signInHosts = list("accounts", "auth", "oauth", "idp", "identity", "passport")
    private static let signInPaths = list("identifier", "auth", "oauth", "authorize", "session", "sessions", "saml", "acceder")
    private static let signUpWords = list(
        "sign up", "signup", "register", "registration", "create account", "create an account", "create your account",
        "creer un compte", "creer ton compte", "creer votre compte", "cree ton compte", "creez votre compte", "inscription",
        "s inscrire", "inscris toi", "inscrivez vous", "registrarse", "registro", "registrate", "crear cuenta",
        "crear una cuenta", "crea tu cuenta", "registrati", "registrazione", "crea account", "crea un account",
        "registrieren", "konto erstellen")
    /// The whole title of a button that goes to the next step.
    private static let nextWords: Set<String> = [
        "next", "continue", "suivant", "continuer", "siguiente", "continuar", "avanti", "continua", "weiter",
    ]
    private static let subscribeWords = list(
        "subscribe", "sign up", "s abonner", "s inscrire", "suscribirse", "suscribirme", "iscriviti", "abonnieren",
        "send", "envoyer", "enviar", "invia")
}
