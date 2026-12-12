# Missions et cible `app` : vérification de bout en bout

Tâche 10 du plan `docs/superpowers/plans/2026-12-01-agent-fill-missions.md` (OP-32), branche `feat/agent-fill-missions`. Les suites automatiques ont été lancées. Le parcours à la main n'a pas été fait : il a besoin du Mac et de l'iPhone de Quentin (Face ID, panneaux d'accord, Accessibilité, build personnel signé du helper). Aucune app n'a été installée ni lancée, aucun outil MCP OnePass n'a été appelé.

## Suites automatiques

| Suite | Résultat |
| --- | --- |
| `cd core && cargo test --workspace` (premier passage) | Arrêt sur un test : `onepass-cli` `tests/ssh.rs` `agent_lists_only_use_in_agent_keys` (« the agent did not stop », machine chargée). Seul seul : 1/1 vert en 22 s. |
| `cargo test --workspace --no-fail-fast` | 156 suites, 4459 tests passés, 0 échec, 12 ignorés. Les seules erreurs sont les faux doctests ci-dessous. |
| Doctests dans la série complète | Faux positif connu : `E0463 can't find crate for onepass_core` (et `onepass_bridge`, `onepass_relay`, `onepass_mcp`, `onepass_cdp`, `onepass_mcp_relay`). |
| `cargo test --workspace --doc` seul | Code de sortie 0, 16 suites, aucun échec. Le faux positif est confirmé. |
| `make -C apple build-mac` | `BUILD SUCCEEDED`. |
| `make -C apple test` | Code 2. FillKit vert (63 tests Swift Testing, 3 XCTest). VaultKit : 1235 tests, 168 suites, 143 problèmes en 21 suites, en 985 s. Le `make` s'est arrêté là, donc DesignKit et CompanionKit n'ont pas tourné dans ce passage. |
| VaultKit, relance de chacune des 21 suites seule (`swift test --package-path apple/VaultKit --filter <suite>`, `ONEPASS_FFI_XCFRAMEWORK=../build/test/OnePassFFI.xcframework`) | 19 vertes. 132 problèmes « Time limit was exceeded » sur 143 au premier passage (machine chargée). Reste 2 rouges, ci-dessous. |
| `swift test` DesignKit | Vert, 161 tests en 26 suites. |
| `swift test` CompanionKit | Vert, 11 tests en 2 suites. |
| `make -C apple core` après les tests | Code 0, les bindings livrés sont rétablis. `git status --short` ne montre que les fichiers de docs de cette tâche. |

Suites VaultKit vertes en relance seule : AccountChange, AgentControl, AgentFillPolicy, AutoFillProvider, DeveloperHosts, DuplicatesSession, IdentityStoreSync, NewVaultOffer, PairingApproverHardening, PairingFlow, PairingNewcomerHardening, PairingRendezvous, PhoneApprovals, RemoteResponder, RemoteUnlock, SecretBytesFfi, SyncCoordinatorStoreSafety, SyncCoordinator, SyncHealth.

### Deux échecs qui ne sont pas des dépassements de temps

1. **`OrgInviteLinkTests.swift:16`** (`onlyOnepassOrgJoinIsAJoinLink`) : `Cleon://ORG/join` refusé, `isJoinLink` n'accepte que `onepass`. Déjà connu, antérieur à cette branche (renommage 7ce3f12e1). Échoue aussi seul, en 0,01 s.
2. **`TravelModeTests.swift:72`** (`refusalsHaveFrenchMessages`) : `VaultError.developerMessage("SSH key: wrong passphrase")` n'est pas égal à `String(localized: "Phrase de passe incorrecte.", bundle: VaultKitStrings.bundle)`. Échoue aussi seul. Cette branche ne touche ni `VaultError.swift` ni ce test, et le test dépend de la langue de l'hôte. Probablement antérieur à la branche, mais non vérifié sur la base. À confirmer par le contrôleur.

Les 2 autres tests de cette suite (`unsyncedWritesKeepTheVaultOnTheDevice`, `vaultLeavesAndComesBackWithTheOtherDevicesWrites`) ont dépassé le temps au premier passage et passent en relance.

## Parcours à la main (étape 2)

Chaque point est **non fait (à faire avec Quentin)**.

Prérequis : Mac déverrouillé, helper installé par build personnel signé, Accessibilité accordée, page de connexion de test en HTTPS local ouverte dans le navigateur intégré de Claude.

| Point | État |
| --- | --- |
| Dans une session Claude, demander la connexion : panneau `open_mission` sur le Mac avec la demande citée | non fait (à faire avec Quentin) |
| Même panneau sur l'iPhone, avec la demande citée | non fait (à faire avec Quentin) |
| Remplissage après accord, cible `{"app": "frontmost"}` | non fait (à faire avec Quentin) |
| Réponse de l'outil `["username","password"]` | non fait (à faire avec Quentin) |
| Journal avec `origin` et `mission_id` | non fait (à faire avec Quentin) |
| `origin: "page"` refusé, sans panneau | non fait (à faire avec Quentin) |
| Site hors mission refusé (`out_of_mission`), sans panneau | non fait (à faire avec Quentin) |
| Même flux dans Chrome avec mission | non fait (à faire avec Quentin) |

### Contrôles en direct reportés des tâches précédentes

| Point | État |
| --- | --- |
| `AXDOMInputType` présent dans le navigateur intégré de Claude (le champ mot de passe est-il vu comme `AXTextField` ?) | non fait (à faire avec Quentin) |
| Règle du focus en usage réel : quand l'agent demande, le focus est-il dans la zone de saisie du chat de Claude (la sonde rend alors `no_page_url`) ? Si oui, repli prévu : zone web dans la fenêtre principale et visible à l'écran | non fait (à faire avec Quentin) |
| `CFHash(AXUIElement)` stable d'une lecture à l'autre (`page_handle`) | non fait (à faire avec Quentin) |
| Coût de `SecCodeCheckValidity` par sonde sur Claude.app | non fait (à faire avec Quentin) |
| Le panneau d'accord montre le nom de l'app et les libellés « App » / « Cible », sur Mac et iPhone | non fait (à faire avec Quentin) |
| La ligne de mission et « Fermer la mission » sur Mac et iPhone ; le « +N sites » | non fait (à faire avec Quentin) |
