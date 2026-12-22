import Foundation
import Testing

@testable import FillKit

/// The identifier step of a sign-in, and everything that looks like one and is not.
@Suite struct SignInStepTests {
    private func page(
        _ url: String, bundleID: String = "com.google.Chrome", windowTitle: String? = nil, role: String = "AXTextField",
        subrole: String? = nil, id: String? = nil, type: String? = nil, label: String? = nil, placeholder: String? = nil,
        classes: [String] = []
    ) -> FieldSnapshot {
        FieldSnapshot(
            role: role, subrole: subrole, placeholder: placeholder, label: label, domIdentifier: id, domClasses: classes,
            domInputType: type, bundleID: bundleID, windowTitle: windowTitle, url: URL(string: url), inWebArea: true)
    }

    private func isStep(_ f: FieldSnapshot, _ around: FieldSurroundings = FieldSurroundings()) -> Bool {
        SignInStep.isIdentifier(f, around: around)
    }

    @Test func googleIdentifierStep() {
        let url = "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com"
        let buttons = FieldSurroundings(buttons: ["Next", "Create account", "Forgot email?"])
        #expect(isStep(page(url, id: "identifierId", type: "email", label: "Email or phone"), buttons))
        #expect(
            isStep(
                page(url, id: "identifierId", type: "email", label: "Adresse e-mail ou numéro de téléphone"),
                FieldSurroundings(buttons: ["Suivant", "Créer un compte"], pageTitle: "Connexion : comptes Google")))
    }

    @Test func microsoftIdentifierStep() {
        let url = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1"
        #expect(
            isStep(
                page(url, id: "i0116", type: "email", label: "Enter your email, phone, or Skype.",
                    placeholder: "Email, phone, or Skype"),
                FieldSurroundings(buttons: ["Next"], pageTitle: "Sign in to your account")))
        #expect(
            isStep(
                page(url, id: "i0116", type: "email", placeholder: "E-mail, téléphone ou identifiant Skype"),
                FieldSurroundings(buttons: ["Suivant"], pageTitle: "Connectez-vous à votre compte")))
    }

    @Test func emailAloneOnASignInPage() {
        #expect(isStep(page("https://slack.com/signin", type: "email", placeholder: "name@work-email.com")))
        #expect(isStep(page("https://id.atlassian.com/", id: "email", label: "Email")))
        #expect(isStep(page("https://example.com/", type: "email"), FieldSurroundings(pageTitle: "Se connecter")))
        #expect(isStep(page("https://example.com/", type: "email"), FieldSurroundings(buttons: ["Log in"])))
        #expect(isStep(page("https://example.com/", label: "이메일"), FieldSurroundings(pageTitle: "로그인")))
    }

    @Test func usernameAloneNeedsNoOtherSign() {
        #expect(isStep(page("https://example.com/", id: "username")))
        #expect(isStep(page("https://example.com/", placeholder: "Nom d'utilisateur")))
        #expect(isStep(page("https://example.com/", label: "用户名")))
        // A native app's window, with no web page.
        #expect(isStep(FieldSnapshot(role: "AXTextField", placeholder: "Apple ID", bundleID: "com.example.app")))
    }

    @Test func nativeEmailFieldNeedsASignInWindow() {
        let f = FieldSnapshot(role: "AXTextField", placeholder: "Email", bundleID: "com.example.app", windowTitle: "Contacts")
        #expect(!isStep(f))
        #expect(isStep(f, FieldSurroundings(buttons: ["Continue"])))
        #expect(isStep(f, FieldSurroundings(buttons: ["Sign In", "Help"])))
    }

    @Test func aPasswordElsewhereOnThePageMakesItTheIdentifier() {
        let password = FieldSnapshot(role: "AXTextField", subrole: "AXSecureTextField", bundleID: "x")
        let email = page("https://example.com/", type: "email")
        #expect(isStep(email, FieldSurroundings(others: [password])))
        // Two passwords: a sign-up or a change of password.
        #expect(!isStep(email, FieldSurroundings(others: [password, password])))
    }

    // MARK: What must get nothing

    @Test func newsletterIsNotASignIn() {
        #expect(!isStep(page("https://example.com/blog", type: "email", placeholder: "Your email"), FieldSurroundings(buttons: ["Subscribe"])))
        #expect(!isStep(page("https://example.com/blog", type: "email"), FieldSurroundings(buttons: ["S'abonner", "Continuer"])))
        #expect(!isStep(page("https://example.com/login", id: "newsletter-email", type: "email")))
        #expect(!isStep(page("https://example.com/", type: "email", label: "Email")))
    }

    @Test func longerFormsAreNotASignIn() {
        let name = FieldSnapshot(role: "AXTextField", label: "First name", bundleID: "x")
        #expect(!isStep(page("https://example.com/login", type: "email"), FieldSurroundings(others: [name])))
        // A search box in the page's header does not count as a field of the form.
        let search = FieldSnapshot(role: "AXTextField", label: "Search", bundleID: "x")
        #expect(isStep(page("https://example.com/login", type: "email"), FieldSurroundings(others: [search])))
    }

    @Test func signUpIsNotASignIn() {
        #expect(!isStep(page("https://github.com/signup", id: "email", type: "email", label: "Email")))
        #expect(!isStep(page("https://example.com/", id: "username"), FieldSurroundings(pageTitle: "Créer un compte")))
    }

    @Test func searchBoxesGetNothing() {
        let url = "https://accounts.google.com/login"
        #expect(!isStep(page(url, role: "AXSearchField", id: "login")))
        #expect(!isStep(page(url, subrole: "AXSearchField", id: "login")))
        #expect(!isStep(page("https://www.google.com/", role: "AXComboBox", id: "APjFqb", label: "Rechercher")))
        #expect(!isStep(page("https://www.google.com/", id: "q")))
        #expect(!isStep(page(url, type: "search", label: "Username")))
        #expect(!isStep(page(url, label: "Search users by username")))
        #expect(!isStep(page(url, placeholder: "Buscar por correo")))
        #expect(!isStep(page(url, placeholder: "搜索邮箱")))
    }

    @Test func chatInputsGetNothing() {
        #expect(!isStep(page("https://chatgpt.com/auth/x", role: "AXTextArea", id: "prompt-textarea", label: "Ask anything")))
        #expect(!isStep(page("https://example.com/login", label: "Message")))
        #expect(!isStep(page("https://example.com/login", placeholder: "Envoyer un message à #général")))
        #expect(!isStep(FieldSnapshot(role: "AXTextArea", label: "Message to Ana", bundleID: "com.tinyspeck.slackmacgap")))
    }

    @Test func addressBarsGetNothing() {
        // The window's document gives these a page address: they are not in the page all the same.
        let url = URL(string: "https://accounts.google.com/signin")
        for (bundle, label) in [
            ("com.google.Chrome", "Address and search bar"), ("com.google.Chrome", "Barre d'adresse et de recherche"),
            ("com.apple.Safari", "Smart Search Field"), ("com.apple.Safari", "Champ de recherche intelligent"),
            ("com.example.browser", "Address and search bar"),
        ] {
            #expect(!isStep(FieldSnapshot(role: "AXTextField", label: label, bundleID: bundle, url: url)), "\(label)")
        }
        #expect(!isStep(FieldSnapshot(role: "AXTextField", label: "Username", bundleID: "com.google.Chrome", url: url)))
    }

    @Test func otherInputsGetNothing() {
        #expect(!isStep(page("https://example.com/login", label: "Captcha")))
        #expect(!isStep(page("https://example.com/login", type: "date", label: "Login date")))
        #expect(!isStep(page("https://example.com/login", label: "Company")))
        #expect(!isStep(page("https://example.com/login", type: "number", label: "User ID")))
    }

    // MARK: The classifier with these rules

    @Test func searchBoxAboveAPasswordIsNoUsername() {
        let password = FieldSnapshot(role: "AXSecureTextField", bundleID: "x")
        let search = FieldSnapshot(role: "AXTextField", placeholder: "Rechercher", bundleID: "x")
        #expect(FieldClassifier.kind(search, above: nil, below: password) == .other)
        let user = FieldSnapshot(role: "AXTextField", placeholder: "Login", bundleID: "x")
        #expect(FieldClassifier.kind(user, above: nil, below: password) == .username)
    }

    @Test func oneTimeCodeLabels() {
        func kind(_ label: String, id: String? = nil) -> FieldKind {
            FieldClassifier.kind(FieldSnapshot(role: "AXTextField", label: label, domIdentifier: id, bundleID: "x"), above: nil)
        }
        for label in [
            "Enter code", "Enter the 6-digit code", "Authentication code", "Saisissez le code", "Code d'authentification",
            "Code de validation", "Código de verificación", "Codice di verifica", "验证码", "인증 코드",
        ] { #expect(kind(label) == .oneTimeCode, "\(label)") }
        #expect(kind("", id: "totpPin") == .oneTimeCode)
        #expect(kind("", id: "idTxtBx_SAOTCC_OTC") == .oneTimeCode)
        for label in [
            "Postal code", "Code postal", "Promo code", "Enter your gift card code", "Enter the code on your card",
            "Country code", "Search code", "Code promo", "Source code",
        ] { #expect(kind(label) == .other, "\(label)") }
    }
}
