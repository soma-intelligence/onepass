import AppIntents

/// Siri and Spotlight phrases, in French.
struct OnePassShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: OpenItemIntent(),
            phrases: ["Ouvrir \(\.$item) dans \(.applicationName)"],
            shortTitle: "Ouvrir un élément",
            systemImageName: "key")
        AppShortcut(
            intent: CopyTotpIntent(),
            phrases: ["Copier le code de \(\.$item) avec \(.applicationName)"],
            shortTitle: "Copier le code",
            systemImageName: "clock.badge.checkmark")
        AppShortcut(
            intent: GeneratePasswordIntent(),
            phrases: ["Générer un mot de passe avec \(.applicationName)"],
            shortTitle: "Générer un mot de passe",
            systemImageName: "dice")
        AppShortcut(
            intent: LockVaultIntent(),
            phrases: ["Verrouiller \(.applicationName)"],
            shortTitle: "Verrouiller Cleon",
            systemImageName: "lock")
        #if os(iOS)
        // Starts the Travel Mode trip's Live Activity path (HIG: one App Shortcut for it).
        AppShortcut(
            intent: EnterTravelModeIntent(),
            phrases: ["Activer le Travel Mode avec \(.applicationName)"],
            shortTitle: LocalizedStringResource("travel.intent.enter", table: "TravelActivity"),
            systemImageName: "airplane")
        #endif
    }
}
