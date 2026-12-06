# Board
<!-- board v1 prefix:OP next:45 -->

## Roadmap

## Doing
- OP-1 P1 Remplir partout (helper Mac OnePass Fill) `since:2026-11-23`
  Reste : Fusionné dans main via la PR #16 le 2026-11-27 ; restent les vérifs à la main (Accessibilité, tests UI Mac).
- OP-2 P1 Refonte accueil et abonnement Soma One `since:2026-11-25`
  Reste : feat/home-redesign (PR #16 mergée) mais spec Soma One non commitée, serveur d'abonnement (Sign in with Apple, App Store Server Notifications v2) pas commencé.
- OP-3 P2 Configuration 2FA et passkeys par site (vague 2, pack de sites) `since:2026-11-15`
  Reste : plan vague 2 écrit (10 tâches), code du site pack, parseur core et recettes non faits ; vagues 0 et 1 sur main locale non poussée.
- OP-4 P2 OnePass Business E0 + E1 (organisations) `since:2026-11-13`
  Reste : PR #36 non fusionnée. Partie Swift compile, 59 tests VaultKit organisations passent (SSO compris), écrans SSO ajoutés au projet Xcode (0dafe52e9). App Mac compilée avec noyau dev-fast-kdf (pas le noyau livré) : build release à refaire. App iPhone pas vérifiée. Branche feat/business-e0-e1 non poussée, migrations non appliquées, pas de deno check, CI org_e2e en échec (wasm proto à recommiter), clé d'appareil à lier au roster (E2).
- OP-5 P2 Guarded Kit : serveur de realms `since:2026-11-20`
  Reste : client complet sur la PR #12 ; serveur HTTP des 3 realms (Azure, AWS, GCP) à construire, pinned_realms() vide ; Quentin doit valider le coût des 3 realms avant déploiement.
- OP-12 P1 MCP : le relais survit au verrouillage et se reconnecte `since:2026-11-27`
  Le relais quitte sans rien dire quand l'app est verrouillée ; l'app doit envoyer une ligne que le relais affiche sur stderr.
  Reste : PR #19 (fix/mcp-relay-survives-lock) en CI ; après fusion, reconstruire l'app Mac (update-onepass.sh) pour livrer le nouvel onepass-mcp.
- OP-19 P3 Effacement de données courtier et vérification de fuite (type Incogni) `since:2026-12-04`
  Reste : suite confidentialité codée dans la PR #31 (vérif de fuite email côté serveur Soma via HIBP, 593 courtiers en liste signée, mode A lettres de retrait, mode B service géré désactivé par défaut, vue de sur-partage), non fusionnée.
- OP-28 P1 Validation par iPhone des actions sensibles des agents hors coffre (push, déploiement, dépense) `since:2026-11-29`
  Reste : fusionné dans le main local le 2026-12-01 (889d6fed8), non poussé ; à vérifier sur appareils : push silencieux CloudKit vers le Mac, Face ID sur une action externe, hooks git pre-push et Claude Code en vrai, VoiceOver sur Mes agents
- OP-32 P1 Missions et provenance pour le remplissage agent, cible navigateur intégré de Claude `since:2026-12-01`
  Reste : spec + essai sur docs/agent-fill-missions (non poussée) ; dépendances sur main local (agent-identity fusionnée 889d6fed8, fill-anywhere déjà là) ; plan à écrire
- OP-33 P2 Écran de connexion Cleon façon Soma News (bienvenue iOS) `since:2026-12-03`
  Reste : PR #40 ouverte, non fusionnée. Nouvel écran validé par Quentin (on le garde) ; branche feat/cleon-welcome (16d2ad7b1) à fusionner.
- OP-34 P1 Cléon Pro, Famille et Business (offre payante) `since:2026-12-03`
  Reste : fusionnée dans main local (b795bf686), N2 corrigé, flag CLEON_STORE_BUILD toujours éteint. Plan décidé le 2026-12-04 : tout dans Pro. Spec et plan Stripe écrits dans onepass-pro (docs/superpowers, 2026-12-04), pas encore codés. Avant d'activer : décisions fondateur (gratuits actuels SSH/MCP, organisations sans Stripe, page somalabs.me/onepass/business), produits ASC, test sandbox sur appareil. Puis Stripe (étape 5).
- OP-37 P1 Import des passkeys depuis les autres gestionnaires (CXF/CXP, Bitwarden, 1Password) `since:2026-12-04`
  Reste : clippy OK, build Mac en cours à la fin de la session ; tests non confirmés. Vérifier la sortie des tests avant de passer en Done.
- OP-39 P1 Papiers prêts à présenter : expiration, rappels J-90/J-30, lien mode voyage, hors ligne `since:2026-12-04`
  Reste : PR #33 ouverte, en attente de relecture. Écran Présenter à vérifier à l'œil.
- OP-40 P1 Fiche d'urgence et partage temporaire (tag urgence, Watch, liens qui expirent) `since:2026-12-04`
  Reste : statut inconnu après la session ; vérifier le code et les commits avant de changer la carte.
- OP-41 P1 Déverrouillage Mac par Apple Watch (LAPolicy biometrics or watch) `since:2026-12-04`
  Reste : PR #34 ouverte, non fusionnée. Manques comblés : écran de verrouillage affiche « Apple Watch introuvable » si la Watch est loin, verrouillée ou retirée (réglage reste actif) ; Mac sans Touch ID peut se déverrouiller par la Watch. Build pas confirmé.
- OP-42 P1 Présence Apple Watch : clé de présence UWB, remplissage sans geste, rythme cardiaque comme preuve de port, signal de contrainte optionnel `since:2026-12-04`
  Reste : PR #34 non fusionnée. Présence sans geste jugée non faisable si validation App Store visée ; remplacée par « Toucher pour autoriser » sur Watch (même branche, agent relancé, build pas confirmé).
- OP-43 P1 Connexion sans QR : mot de passe seul pour tout compte trouvé dans le trousseau iCloud (perso, serveur Cléon, pro, plusieurs comptes) `since:2026-12-05`
  Reste : agent lancé, rendu non reçu à la fin de la session ; aucun commit code pour cette carte (seul le commit board 119a5b44d). Vérifier les 3 cas (compte serveur Cléon, compte pro, plusieurs comptes) et les tests avant de passer en Done.
- OP-44 P1 Offre payante Cléon activable depuis la base (pro_enabled), comme Soma News `since:2026-12-05`

## Blocked
- OP-6 P1 Déclaration ANSSI et disponibilité en France
  Bloqué : Quentin dépose le dossier (onepass-work/anssi) sur demarche.numerique.gouv.fr et fournit le récépissé ; ensuite ITSEncryptionExportComplianceCode et soumission de la mise à jour.
- OP-29 P0 Test réel du déverrouillage à distance (inscription au Mac puis Face ID)
  Bloqué : Quentin, devant le Mac déverrouillé : Réglages > Développeur > carte iPhone (Approuver aussi sur l'iPhone, Déverrouiller depuis mon iPhone), puis iPhone Réglages > Agents > Approuver les demandes sur cet iPhone.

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

## Done
- OP-38 P1 Règle d'usage par secret pour les agents IA (durée, portée, approbation, journal) `since:2026-12-04` `done:2026-12-04` `9d1001d9e`
  Reste : PR #32 non fusionnée. App Mac et simulateur iPhone compilent sans avertissement. Liste des agents appairés Mac seulement (identifiant saisi à la main sur iPhone et iPad). À vérifier sur appareil iPhone et iPad.
- OP-18 P3 Transfert sans fil vers un appareil hors Apple (Android, Windows, Linux) `since:2026-12-04` `done:2026-12-04`
  Reste : PR #39 non fusionnée. Tests ciblés passants. Éléments passés par QR codes chiffrés, ouverture par page web ou `onepass transfer open`. Test bout en bout Android, Windows, Linux à faire.
- OP-17 P3 Coffre haute sécurité verrouillé par YubiKey `since:2026-12-04` `done:2026-12-04`
  Reste : PR #38 non fusionnée. Tests ciblés passants. Jamais essayé avec une vraie YubiKey.
- OP-31 P2 Nouvelle icône Cléon : pavé soft (iOS, Mac, Watch) `since:2026-11-30` `done:2026-11-30`
- OP-27 P1 Gestionnaire d'identité des agents : droits limités dans le temps, vue Mes agents sur iPhone, coupure à distance `since:2026-11-29` `done:2026-11-29`
- OP-26 P1 Rotation automatique des clés API (GitHub, Azure, Stripe, OpenAI...) et alertes d'expiration `since:2026-11-29` `done:2026-11-29`
  Reste : test réel avec de vrais jetons fournisseurs, revue des traductions de, ko, zh-Hans, choix de Quentin sur Stripe et la portée MCP. Code sur feat/key-rotation (onepass-work/key-rotation, 31a69ce14, non poussé).
- OP-14 P2 Documents NFC : passeport (P1) `done:2026-11-27`
  Spec réglée le 2026-11-21, plan écrit (nfc-documents-p1-passport), code pas commencé.
- OP-20 P1 Renommage de l'app en Cleon (nom affiché uniquement) `done:2026-11-26` `7ce3f12e1`
- OP-22 P1 Version 1.0.5 soumise sur iOS et Mac `done:2026-11-26`
- OP-21 P1 Carte de connexion en un clic dans l'extension `done:2026-11-25` `02aaa5845`
- OP-23 P2 Guarded Kit côté client (compte, FFI, CLI, app) `done:2026-11-21` `8581dcaa4`
- OP-24 P2 Spec documents NFC d'identité `done:2026-11-21` `5366ebb28`
