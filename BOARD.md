# Board
<!-- board v1 prefix:OP next:39 -->

## Roadmap

## Doing
- OP-1 P1 Remplir partout (helper Mac OnePass Fill) `since:2026-11-23`
  Reste : Fusionné dans main via la PR #16 le 2026-11-27 ; restent les vérifs à la main (Accessibilité, tests UI Mac).
- OP-3 P2 Configuration 2FA et passkeys par site (vague 2, pack de sites) `since:2026-11-15`
  Reste : Tâches 1-8 et 10 en place (pack, parseur, FFI, store, bandeaux, 14 sites en brouillon non vérifiés). Reste : clé de signature (OP-9), captures pour Quentin (tâche 9), vérifier les URLs et poser verified, 6 sites sans URL (discord, x, reddit, notion, openai, aws).
- OP-4 P2 OnePass Business E0 + E1 (organisations) `since:2026-11-13`
  Reste : branche feat/business-e0-e1 non poussée, migrations non appliquées, pas de deno check, CI org_e2e en échec (wasm proto à recommiter), clé d'appareil à lier au roster (E2).
- OP-5 P2 Guarded Kit : serveur de realms `since:2026-11-20`
  Reste : serveur de realms écrit (PR feat/guarded-kit-realm), IaC validé non appliqué ; à faire : helpers de libération du secret par cloud, ancres cloud (R1), certificats, déploiement, pinned_realms() ; Quentin valide le coût (voir guarded-kit-cost.md, ~312 USD/mois attendu)
- OP-12 P1 MCP : le relais survit au verrouillage et se reconnecte `since:2026-11-27`
  Le relais quitte sans rien dire quand l'app est verrouillée ; l'app doit envoyer une ligne que le relais affiche sur stderr.
  Reste : PR #19 (fix/mcp-relay-survives-lock) en CI ; après fusion, reconstruire l'app Mac (update-onepass.sh) pour livrer le nouvel onepass-mcp.
- OP-28 P1 Validation par iPhone des actions sensibles des agents hors coffre (push, déploiement, dépense) `since:2026-11-29`
  Reste : fusionné dans le main local le 2026-12-01 (889d6fed8), non poussé ; à vérifier sur appareils : push silencieux CloudKit vers le Mac, Face ID sur une action externe, hooks git pre-push et Claude Code en vrai, VoiceOver sur Mes agents
- OP-32 P1 Missions et provenance pour le remplissage agent, cible navigateur intégré de Claude `since:2026-12-01`
  Reste : spec + essai sur docs/agent-fill-missions (non poussée) ; dépendances sur main local (agent-identity fusionnée 889d6fed8, fill-anywhere déjà là) ; plan à écrire
- OP-33 P2 Écran de connexion Cleon façon Soma News (bienvenue iOS) `since:2026-12-03`
  Reste : écran de bienvenue sur feat/cleon-welcome (16d2ad7b1), hors sujet : la demande visait le paiement (OP-34) ; garder ou jeter
- OP-34 P1 Cléon Pro, Famille et Business (offre payante) `since:2026-12-03`
  Reste : sur main (GitHub d546f1d84), flag CLEON_STORE_BUILD éteint. Décisions 2026-12-04 : SSH/MCP en Pro pour tous, soumission après Stripe (Business compris), page somalabs.me/onepass/business avant, test sandbox iPhone avant. Étape 5 Stripe : codé et relu sur feat/cleon-business-stripe (serveur org-billing, app) + feat/onepass-business du clone Soma_Landing_Page-business (pages Business et bienvenue), rien poussé. Manque le bout en bout en mode test Stripe (Tâche 9) : clé sk_test de Quentin et oui pour installer la CLI Stripe.
- OP-35 P2 Règles app premium (vidéo 8 règles) `since:2026-12-06`
  Reste : Commits 66318615a (carte hors ligne), 50366934f (paywall refait), e429f81ee (i18n), f18a1a4b3 (audit achat), bb628d42b (échec d'achat dans la vue + VoiceOver, Fermer épinglé, barre d'achat sans texte dessous, noms de formules Cléon), 74b992cb0 (ligne Touch ID en taille accessibilité). PaywallUITests 21/21 verts sur iPhone Duo plié, VaultKit 1 343 tests verts en série, build Mac vert. Reste : éditeur, Utiliser du générateur fait disparaître editor.save (EditorAccessibility, NoSaveSheet, OnboardingAndItem, ItemEditorCards rouges hors charge), lien d'invitation cassé sans toast (RXBridge testErrorShowsToast), audit RX Home Search your items tronqué, revue humaine des traductions de/ko/zh-Hans, ASC (ids, groupe, essai 2 semaines, période de grâce), page somalabs.me/onepass/business (404).

## Blocked
- OP-6 P1 Déclaration ANSSI et disponibilité en France
  Bloqué : Quentin dépose le dossier (onepass-work/anssi) sur demarche.numerique.gouv.fr et fournit le récépissé ; ensuite ITSEncryptionExportComplianceCode et soumission de la mise à jour.
- OP-29 P0 Test réel du déverrouillage à distance (inscription au Mac puis Face ID)
  Bloqué : Quentin, devant le Mac déverrouillé : Réglages > Développeur > carte iPhone (Approuver aussi sur l'iPhone, Déverrouiller depuis mon iPhone), puis iPhone Réglages > Agents > Approuver les demandes sur cet iPhone.
- OP-2 P1 Refonte accueil et abonnement Soma One `since:2026-11-25`
  Reste : Code Soma One fait (PR onepass + Soma_Backend#9), serveur éteint (SomaOne.serverLive = false). Reste à Quentin : prix, produits ASC, Sign in with Apple, route publique et déploiement du service, clé de signature.
  Bloqué : approuver la route publique /entitlements/v1/* et les prix Soma One (9,99 $ / 89,99 $) avant déploiement et produits ASC

## Todo
- OP-13 P1 Publier 1.0.5 visionOS après la 1.0.3
  visionOS 1.0.3 attend la publication ; créer ensuite la version 1.0.5 avec le build 202611261512 et soumettre.
- OP-15 P2 Mode voyage phase B (calendrier)
  Corriger d'abord le décodeur TravelTrip écrit à la main (M3), puis plan et code de la lecture du calendrier.
- OP-16 P2 CI rouge sur main
  Les tests du core bloquent 4 à 6 h et l'émulateur Android adb est instable ; trouver et corriger.
- OP-8 P0 Mac Fill : nouvel App ID et build installé
  Question : Quentin autorise l'installation d'un build avec le helper (enregistre me.quentincaron.onepass.fill sur la team M968YV4J8W), secret de release à créer.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
- OP-9 P0 Clé de signature du pack de sites et licence CC-BY-4.0
  Question : Quentin crée la clé de signature (secret GitHub Actions) et tranche la question juridique CC-BY-4.0 dans un build App Store.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
- OP-10 P0 Vérifs à la main extension 2FA
  Question : Quentin teste le clic barre d'outils Chrome (capture activeTab), la checklist Firefox du README et la sonde Safari.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
- OP-11 P0 CLA de la PR publique et pousser les branches locales
  Question : Quentin signe le CLA sur la PR #7 et dit oui au push de la main locale (key usage log, travel auto, 2FA) et de feat/business-e0-e1.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
- OP-7 P0 Nom Cleon : recherche de marque et domaine
  Question : Quentin confirme le nom Cleon (renommage du 2026-11-26) et lance la recherche INPI/USPTO ; puis renommer App Store Connect, la page /onepass et le dépôt.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
- OP-30 P2 VaultKit : comparer les 144 échecs de tests à main
  Reste : suite complète 1231 tests, 144 échecs (sync, unlock distant, délais), lancés pendant le build Mac, pas comparés à main. Test éditeur `preparedForSaveDropsEmptyAndRel...` échoué une fois, à revérifier isolé.

## Later
- OP-17 P3 Coffre haute sécurité verrouillé par YubiKey
- OP-18 P3 Transfert sans fil vers un appareil hors Apple
- OP-19 P3 Effacement de données courtier et vérification de fuite (type Incogni)

## Done
- OP-38 P2 iPhone: recherche en bas (onglet search iOS 26) `done:2026-12-10`
- OP-36 P2 Panneau compte sous la colonne d'état de l'iPhone Duo plié `done:2026-12-06`
- OP-31 P2 Nouvelle icône Cléon : pavé soft (iOS, Mac, Watch) `since:2026-11-30` `done:2026-11-30`
- OP-27 P1 Gestionnaire d'identité des agents : droits limités dans le temps, vue Mes agents sur iPhone, coupure à distance `since:2026-11-29` `done:2026-11-29`
- OP-26 P1 Rotation automatique des clés API (GitHub, Azure, Stripe, OpenAI...) et alertes d'expiration `since:2026-11-29` `done:2026-11-29`
  Reste : test réel avec de vrais jetons fournisseurs, revue des traductions de, ko, zh-Hans, choix de Quentin sur Stripe et la portée MCP. Code sur feat/key-rotation (onepass-work/key-rotation, 31a69ce14, non poussé).
- OP-14 P2 Documents NFC : passeport (P1) `done:2026-11-27`
  Spec réglée le 2026-11-21, plan écrit (nfc-documents-p1-passport), code pas commencé.
- OP-20 P1 Renommage de l'app en Cleon (nom affiché uniquement) `done:2026-11-26` `7ce3f12e1`
- OP-21 P1 Carte de connexion en un clic dans l'extension `done:2026-11-25` `02aaa5845`
- OP-22 P1 Version 1.0.5 soumise sur iOS et Mac `done:2026-11-26`
- OP-23 P2 Guarded Kit côté client (compte, FFI, CLI, app) `done:2026-11-21` `8581dcaa4`
- OP-24 P2 Spec documents NFC d'identité `done:2026-11-21` `5366ebb28`
