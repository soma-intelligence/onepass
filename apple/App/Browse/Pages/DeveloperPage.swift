import DesignKit
import SwiftUI
import VaultKit

/// Développeur page: the tools of milestone 7 (SSH agent, MCP server) and the CLI. On the Mac the app
/// serves the agent and the MCP server on its own vaults: their rows open Réglages > Développeur.
/// Elsewhere they run from the `onepass` command line, with its own data folder, and a guide says how.
struct DeveloperPage: View {
    @Environment(AppModel.self) private var model
    #if os(macOS)
    @Environment(\.openSettings) private var openSettings
    #endif
    @State private var guide: DeveloperGuide?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.l) {
                Text("Développeur")
                    .font(.largeTitle.bold())
                    .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                RXCard {
                    row("app.sshAgent", "browse.keepSshKeysIn", symbol: "key", id: "ssh") { show(.ssh) }
                    row("app.mcpServer", "browse.letAiAgentUse", symbol: "point.3.connected.trianglepath.dotted",
                        id: "mcp") { show(.mcp) }
                    row("browse.cli", "browse.manageVaultsFromTerminal", symbol: "terminal", id: "cli") { guide = .cli }
                }
            }
            .frame(maxWidth: 960, alignment: .leading)
            .padding(.horizontal, Theme.Space.xxl)
            .padding(.vertical, Theme.Space.xl)
            .frame(maxWidth: .infinity)
        }
        .background { Theme.page.ignoresSafeArea() }
        .navigationTitle(String(localized: "Développeur"))
        .sheet(item: $guide) { guide in
            DeveloperGuideSheet(guide: guide)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("page.developer")
    }

    /// A tool: its technical name, then what it does in plain words.
    private func row(
        _ title: LocalizedStringKey, _ gloss: LocalizedStringKey, symbol: String, id: String,
        open: @escaping () -> Void
    ) -> some View {
        Button(action: open) {
            HStack(spacing: Theme.Space.m) {
                Image(systemName: symbol)
                    .rxFont(.body)
                    .foregroundStyle(.secondaryInk)
                    .frame(width: 28)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(title).rxFont(.body)
                    Text(gloss).rxFont(.footnote).foregroundStyle(.secondaryInk)
                }
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                RXChevron()
            }
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.m)
            .contentShape(.rect)
            .accessibilityElement(children: .combine)
        }
        .rxPress()
        .accessibilityIdentifier("developer.\(id)")
    }

    /// The Mac app serves the agent and the MCP server: their settings. Elsewhere, the CLI guide.
    private func show(_ g: DeveloperGuide) {
        #if os(macOS)
        // RX: the Réglages page of the main window; else the Settings window.
        if !model.openSettingsInWindow(.developer) {
            model.settingsPageRequest = .developer
            openSettings()
        }
        #else
        guide = g
        #endif
    }
}

// MARK: - Guides

enum DeveloperGuide: String, Identifiable {
    case ssh, mcp, cli
    var id: String { rawValue }
}

/// How to start a milestone 7 tool from the CLI, with commands to copy.
struct DeveloperGuideSheet: View {
    let guide: DeveloperGuide
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Space.l) {
                    content
                    devModeNote
                }
                .padding(Theme.Space.xl)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("OK") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(width: 600, height: 620)
        .onExitCommand { dismiss() }
        #endif
    }

    private var title: String {
        switch guide {
        case .ssh: String(localized: "app.sshAgent")
        case .mcp: String(localized: "app.mcpServer")
        case .cli: String(localized: "browse.cli")
        }
    }

    @ViewBuilder private var content: some View {
        switch guide {
        case .ssh: ssh
        case .mcp: mcp
        case .cli: cli
        }
    }

    private func copy(_ code: String) {
        model.session.copy(code, concealed: false)
        model.showToast(String(localized: "browse.commandCopied"))
    }

    private func step(_ text: String, _ code: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
            CodeBox(code: code, onCopy: copy)
        }
    }

    @ViewBuilder private var ssh: some View {
        Text("browse.cliAgentServesSsh")
            .fixedSize(horizontal: false, vertical: true)
        step(String(localized: "browse.createKeyAndMake"),
             #"onepass ssh-key generate --title "Github" --type ed25519 --host github.com --agent"#)
        step(String(localized: "browse.startAgentThenPoint"),
             "onepass ssh-agent\nexport SSH_AUTH_SOCK=~/.onepass-dev/ssh-agent.sock")
        step(String(localized: "browse.toSignGitCommits"),
             "git config --global gpg.format ssh\ngit config --global user.signingkey \"$(onepass ssh-key public Github)\"\ngit config --global commit.gpgsign true")
        step(String(localized: "browse.writeSshConfigurationFor"),
             "onepass ssh-key config --out ~/.onepass-ssh")
        Button {
            dismiss()
            model.showItems(.category(.sshKey))
        } label: {
            Label("browse.viewMySshKeys", systemImage: "key.fill")
        }
    }

    @ViewBuilder private var mcp: some View {
        Text("browse.cliMcpServerSpeaks")
            .fixedSize(horizontal: false, vertical: true)
        step(String(localized: "browse.createVaultForAgents"),
             #"onepass vault create "Agents" --mcp-access"#)
        step(String(localized: "browse.chooseWhatAgentsCan"),
             "onepass mcp policy set --vault Agents --scopes metadata,use")
        step(String(localized: "browse.addServerToMcp"),
             """
             {
               "mcpServers": {
                 "onepass": {
                   "command": "/chemin/vers/onepass",
                   "args": ["mcp", "--vault", "Agents"]
                 }
               }
             }
             """)
        Text("browse.signedPolicyDecidesWhat")
            .font(.callout)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var cli: some View {
        Text("browse.onepassCommandBuiltFrom")
            .fixedSize(horizontal: false, vertical: true)
        step(String(localized: "browse.installIt"),
             "cargo install --locked --path core/onepass-cli")
        step(String(localized: "browse.fewCommands"),
             """
             onepass account create
             onepass item list
             onepass generate --length 24
             onepass watchtower
             onepass import export.csv --vault Personnel
             """)
        step(String(localized: "browse.allCommandsAndTheir"), "onepass --help")
    }

    private var devModeNote: some View {
        Text("browse.cliUsesOwnData")
            .font(.callout)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
    }
}
