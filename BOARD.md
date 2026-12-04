# Board
<!-- board v1 prefix:OP next:41 -->

## Roadmap

## Doing
- OP-1 P1 Remplir partout (helper Mac OnePass Fill) `since:2026-11-23`
  Reste : Fusionné dans main via la PR #16 le 2026-11-27 ; restent les vérifs à la main (Accessibilité, tests UI Mac).
- OP-2 P1 Refonte accueil et abonnement Soma One `since:2026-11-25`
  Reste : Spec Soma One dans Soma_Backend main (19cd654) avec section d'amendements, plus spec Cléon (docs/superpowers/specs/2026-12-04-soma-one-design.md). Code fait des deux côtés. PR Soma_Backend #9 (serveur) et onepass #29 (app) ouvertes, pas fusionnées. `SomaOne.serverLive = false` : l'app ne parle pas encore au serveur. Dans Cléon, Soma One débloque seulement Pro.
- OP-3 P2 Configuration 2FA et passkeys par site (vague 2, pack de sites) `since:2026-11-15`
  Reste : plan vague 2 écrit (10 tâches), code du site pack, parseur core et recettes non faits ; vagues 0 et 1 sur main locale non poussée.
- OP-4 P2 OnePass Business E0 + E1 (organisations) `since:2026-11-13`
  Reste : branche feat/business-e0-e1 non poussée, migrations non appliquées, pas de deno check, CI org_e2e en échec (wasm proto à recommiter), clé d'appareil à lier au roster (E2). Build lancé par l'agent, pas de résultat en fin de session.
- OP-12 P1 MCP : le relais survit au verrouillage et se reconnecte `since:2026-11-27`
  Le relais quitte sans rien dire quand l'app est verrouillée ; l'app doit envoyer une ligne que le relais affiche sur stderr.
  Reste : PR #19 (fix/mcp-relay-survives-lock) en CI ; après fusion, reconstruire l'app Mac (update-onepass.sh) pour livrer le nouvel onepass-mcp.
- OP-28 P1 Validation par iPhone des actions sensibles des agents hors coffre (push, déploiement, dépense) `since:2026-11-29`
  Reste : fusionné dans le main local le 2026-12-01 (889d6fed8), non poussé ; à vérifier sur appareils : push silencieux CloudKit vers le Mac, Face ID sur une action externe, hooks git pre-push et Claude Code en vrai, VoiceOver sur Mes agents
- OP-32 P1 Missions et provenance pour le remplissage agent, cible navigateur intégré de Claude `since:2026-12-01`
  Reste : revue finale, 6 points importants (mission revérifiée avant remplissage, ancre Apple du helper, iframe d'un autre site, panneau open_mission, demande citée et titre de page, scope de open_mission) : fix wave commité (commits OP-32 fix jusqu'à 51d34f50c), suite Rust non confirmée. E2E manuel avec Quentin (panneaux Mac et iPhone, remplissage dans le navigateur intégré de Claude, Chrome avec mission) ; contrôles live AXDOMInputType, focus, CFHash, coût SecCode, libellés App/Cible, Fermer la mission, +N sites ; TravelModeTests:72 à confirmer sur la base
- OP-15 P2 Mode voyage phase B (calendrier) `since:2026-12-04`
  Corriger d'abord le décodeur TravelTrip écrit à la main (M3), puis plan et code de la lecture du calendrier.
  Reste : code calendrier et correctif M3 (un voyage mal formé ignoré, pas tout le fichier) écrits sur feat/travel-b, dans le worktree onepass-travel-b (règle globale interdit les worktrees : à déplacer). Rien testé ni commité ; tests VaultKit, build app, push et PR à faire.
- OP-8 P0 Mac Fill : nouvel App ID et build installé `since:2026-12-04`
  Question : Quentin autorise l'installation d'un build avec le helper (enregistre me.quentincaron.onepass.fill sur la team M968YV4J8W), secret de release à créer.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : agent « decide and do » lancé pour OP-7 à OP-11, pas de résultat reçu à la fin de la session.
- OP-9 P0 Clé de signature du pack de sites et licence CC-BY-4.0 `since:2026-12-04`
  Question : Quentin crée la clé de signature (secret GitHub Actions) et tranche la question juridique CC-BY-4.0 dans un build App Store.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : agent « decide and do » lancé pour OP-7 à OP-11, pas de résultat reçu à la fin de la session.
- OP-10 P0 Vérifs à la main extension 2FA `since:2026-12-04`
  Question : Quentin teste le clic barre d'outils Chrome (capture activeTab), la checklist Firefox du README et la sonde Safari.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : agent « decide and do » lancé pour OP-7 à OP-11, pas de résultat reçu à la fin de la session.
- OP-11 P0 CLA de la PR publique et pousser les branches locales `since:2026-12-04`
  Question : Quentin signe le CLA sur la PR #7 et dit oui au push de la main locale (key usage log, travel auto, 2FA) et de feat/business-e0-e1.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : agent « decide and do » lancé pour OP-7 à OP-11, pas de résultat reçu à la fin de la session.
- OP-33 P2 Écran de connexion Cleon façon Soma News (bienvenue iOS) `since:2026-12-03`
  Reste : écran de bienvenue sur feat/cleon-welcome (16d2ad7b1), hors sujet : la demande visait le paiement (OP-34) ; garder ou jeter
- OP-34 P1 Cléon Pro, Famille et Business (offre payante) `since:2026-12-03`
  Reste : spec écrite (docs/superpowers/specs/2026-12-03-cleon-pro-design.md, non suivie par git) ; plan écrit (docs/superpowers/plans/2026-12-03-cleon-pro.md, ignoré par git), relecture et choix d'exécution par Quentin ; état d'exécution à vérifier (onepass-pro/.superpowers/sdd/2026-12-03-cleon-pro/progress.md) ; onboarding Pro modifié (WelcomeScreen.swift, OnboardingFlow.swift) à vérifier puis committer ; collecte maximale décidée par Quentin (utilisateur, navigateur, etc.), allègement pour les formules payantes plus tard ; PNG cleon-home-hero-*.png à la racine (non suivis) à ranger ou supprimer.
- OP-26 P1 Rotation automatique des clés API (GitHub, Azure, Stripe, OpenAI...) et alertes d'expiration `since:2026-11-29`
  Reste : PR #21 (feat/key-rotation) mise à jour avec main, conflits résolus (commandes rotate et approve gardées), 5 traductions de, ko, zh-Hans corrigées, 126 tests Rust OK ; commit b156a3b7b poussé. CI pas verte (environ 56 vérifications encore en cours), PR pas fusionnée. Rapport : cleon-fanout/key-rotation-report.md. Reste à faire : test réel à la main avec tes jetons chez chaque fournisseur (scripts/rotation-manual-test.md), choix Stripe et portée MCP, puis merge.
- OP-36 P1 Cleon : code à usage unique, refonte `since:2026-12-04`
  Reste : PR #28 ouverte, pas fusionnée ; commit f93a04218 poussé. Vérifié sur simulateur iPhone seulement ; build Mac pas lancé (make -C apple build-mac).
- OP-37 P1 Règle d'usage des secrets pour les agents IA (session OP-38) `since:2026-12-04`
  Reste : codé, PR #32 ouverte, pas fusionnée. Compilation Swift (noyau puis app Mac) lancée, résultat non vu ; tests serveur MCP, couche FFI et clippy à confirmer. Relire la PR avant fusion.
- OP-38 P2 Papiers prêts à présenter, rappels d'expiration et lien voyages (session OP-39) `since:2026-12-04`
  Reste : codé, PR #33 ouverte, pas fusionnée. Relire la PR, vérifier les tests et les textes i18n dans les 4 langues (FR, EN, ES, IT). Écran Présenter pas encore vu dans l'app.
- OP-39 P2 Apple Watch : déverrouillage et présence (session OP-41/42) `since:2026-12-04`
  Reste : PR #34 ouverte, pas fusionnée. OP-41 surtout déjà sur main ; l'agent a comblé trois manques. OP-42 (déverrouillage par proximité sans geste) non fait : risque de refus App Store. Relire la PR #34 avant fusion.
- OP-17 P3 Coffre haute sécurité verrouillé par YubiKey `since:2026-12-04`
  Reste : pas de résultat en fin de session ; l'agent attend la fin des tests de non-régression.
- OP-18 P3 Transfert sans fil vers un appareil hors Apple `since:2026-12-04`
  Reste : pas de résultat en fin de session ; même agent et même attente que OP-17.
- OP-40 P2 Détecter les sites non post-quantiques, bouton « Changer pour moi » `since:2026-12-04`
  Reste : session « Cléon : détecter les sites non post-quantiques » (46d269d9) lancée, spec et plan en cours, pas de code avant ta validation. Elle attend tes réponses à ses questions.

## Blocked
- OP-6 P1 Déclaration ANSSI et disponibilité en France
  Bloqué : Quentin dépose le dossier (onepass-work/anssi) sur demarche.numerique.gouv.fr et fournit le récépissé ; ensuite ITSEncryptionExportComplianceCode et soumission de la mise à jour.
- OP-29 P0 Test réel du déverrouillage à distance (inscription au Mac puis Face ID)
  Bloqué : Quentin, devant le Mac déverrouillé : Réglages > Développeur > carte iPhone (Approuver aussi sur l'iPhone, Déverrouiller depuis mon iPhone), puis iPhone Réglages > Agents > Approuver les demandes sur cet iPhone.
- OP-5 P2 Guarded Kit : serveur de realms `since:2026-11-20`
  Bloqué : Quentin valide le coût des 3 realms avant déploiement (estimé 312 USD/mois attendu, 233 bas, 856 haut ; le crédit Azure paie la part Azure).
  Reste : PR #25 à relire et fusionner. Rien déployé, aucune ressource cloud créée.
- OP-35 P2 Collecte de données iOS (utilisateur, navigateur, etc.) pour la recommandation `since:2026-12-04`
  Bloqué : cadrage légal (RGPD, consentement, ATT Apple, règles App Store) à valider par Quentin avant toute collecte. Décision prise : collecter au max pour tous, avec ou sans compte, réduire plus tard pour les formules payantes.
  Reste : partie 1 du design de collecte attend ta validation.
- OP-7 P0 Nom Cleon : recherche de marque et domaine `since:2026-12-04`
  Bloqué : confirmer directement avec Quentin. Le « oui » reçu via une autre session n'est pas une confirmation ; pas de merge ni de push externe sans elle. PR #27 tient OP-7 ; PR #28 ouverte pour OP-36.
  Question : Quentin confirme le nom Cleon (renommage du 2026-11-26) et lance la recherche INPI/USPTO ; puis renommer App Store Connect, la page /onepass et le dépôt.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : rien fusionné. Après confirmation de Quentin : renommer App Store Connect, la page /onepass et le dépôt.

## Todo
- OP-13 P1 Publier 1.0.5 visionOS après la 1.0.3
  visionOS 1.0.3 attend la publication ; créer ensuite la version 1.0.5 avec le build 202611261512 et soumettre.
- OP-16 P2 CI rouge sur main
  Les tests du core bloquent 4 à 6 h et l'émulateur Android adb est instable ; trouver et corriger.
- OP-30 P2 VaultKit : comparer les 144 échecs de tests à main
  Reste : suite complète 1231 tests, 144 échecs (sync, unlock distant, délais), lancés pendant le build Mac, pas comparés à main. Test éditeur `preparedForSaveDropsEmptyAndRel...` échoué une fois, à revérifier isolé.

## Later
- OP-19 P3 Effacement de données courtier et vérification de fuite (type Incogni)

## Done
- OP-31 P2 Nouvelle icône Cléon : pavé soft (iOS, Mac, Watch) `since:2026-11-30` `done:2026-11-30`
- OP-27 P1 Gestionnaire d'identité des agents : droits limités dans le temps, vue Mes agents sur iPhone, coupure à distance `since:2026-11-29` `done:2026-11-29`
- OP-14 P2 Documents NFC : passeport (P1) `done:2026-11-27`
  Spec réglée le 2026-11-21, plan écrit (nfc-documents-p1-passport), code pas commencé.
- OP-20 P1 Renommage de l'app en Cleon (nom affiché uniquement) `done:2026-11-26` `7ce3f12e1`
- OP-21 P1 Carte de connexion en un clic dans l'extension `done:2026-11-25` `02aaa5845`
- OP-22 P1 Version 1.0.5 soumise sur iOS et Mac `done:2026-11-26`
- OP-23 P2 Guarded Kit côté client (compte, FFI, CLI, app) `done:2026-11-21` `8581dcaa4`
- OP-24 P2 Spec documents NFC d'identité `done:2026-11-21` `5366ebb28`
