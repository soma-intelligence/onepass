# Board
<!-- board v1 prefix:OP next:63 -->

## Roadmap

## Doing
- OP-1 P1 Remplir partout (helper Mac OnePass Fill) `since:2026-11-23`
  Reste : Fusionné dans main via la PR #16 le 2026-11-27 ; restent les vérifs à la main (Accessibilité, tests UI Mac).
- OP-3 P2 Configuration 2FA et passkeys par site (vague 2, pack de sites) `since:2026-11-15`
  Reste : Tâches 1-8 et 10 en place (pack, parseur, FFI, store, bandeaux, 14 sites en brouillon non vérifiés). Reste : clé de signature (OP-9), captures pour Quentin (tâche 9), vérifier les URLs et poser verified, 6 sites sans URL (discord, x, reddit, notion, openai, aws).
- OP-4 P2 OnePass Business E0 + E1 (organisations) `since:2026-11-13`
  Reste : PR #36 fusionnée dans main le 2026-12-11. Partie Swift compile, 59 tests VaultKit organisations passent (SSO compris), écrans SSO ajoutés au projet Xcode (0dafe52e9). App Mac compilée avec noyau dev-fast-kdf (pas le noyau livré) : build release à refaire. App iPhone pas vérifiée. Branche feat/business-e0-e1 non poussée, migrations non appliquées, pas de deno check, CI org_e2e en échec (wasm proto à recommiter), clé d'appareil à lier au roster (E2).
- OP-5 P2 Guarded Kit : serveur de realms `since:2026-11-20`
  Reste : serveur de realms écrit (PR feat/guarded-kit-realm), IaC validé non appliqué ; à faire : helpers de libération du secret par cloud, ancres cloud (R1), certificats, déploiement, pinned_realms() ; Quentin valide le coût (voir guarded-kit-cost.md, ~312 USD/mois attendu)
- OP-28 P1 Validation par iPhone des actions sensibles des agents hors coffre (push, déploiement, dépense) `since:2026-11-29`
  Reste : fusionné dans le main local le 2026-12-01 (889d6fed8), non poussé ; à vérifier sur appareils : push silencieux CloudKit vers le Mac, Face ID sur une action externe, hooks git pre-push et Claude Code en vrai, VoiceOver sur Mes agents
- OP-32 P1 Missions et provenance pour le remplissage agent, cible navigateur intégré de Claude `since:2026-12-01`
  Reste : revue finale, 6 points importants (mission revérifiée avant remplissage, ancre Apple du helper, iframe d'un autre site, panneau open_mission, demande citée et titre de page, scope de open_mission) : fix wave lancé, commit et suite Rust non confirmés. E2E manuel avec Quentin (panneaux Mac et iPhone, remplissage dans le navigateur intégré de Claude, Chrome avec mission) ; contrôles live AXDOMInputType, focus, CFHash, coût SecCode, libellés App/Cible, Fermer la mission, +N sites ; TravelModeTests:72 à confirmer sur la base
- OP-33 P2 Écran de connexion Cleon façon Soma News (bienvenue iOS) `since:2026-12-03`
  Reste : PR #40 fusionnée dans main le 2026-12-11. Nouvel écran validé par Quentin (on le garde) ; branche feat/cleon-welcome (16d2ad7b1) à fusionner.
- OP-34 P1 Cléon Pro, Famille et Business (offre payante) `since:2026-12-03`
  Reste : sur main (GitHub d546f1d84), flag CLEON_STORE_BUILD éteint. Décisions 2026-12-04 : SSH/MCP en Pro pour tous, soumission après Stripe (Business compris), page somalabs.me/onepass/business avant, test sandbox iPhone avant. Étape 5 Stripe : codé et relu sur feat/cleon-business-stripe (serveur org-billing, app) + feat/onepass-business du clone Soma_Landing_Page-business (pages Business et bienvenue), rien poussé. Manque le bout en bout en mode test Stripe (Tâche 9) : clé sk_test de Quentin et oui pour installer la CLI Stripe.
- OP-35 P2 Règles app premium (vidéo 8 règles) `since:2026-12-06`
  Reste : Commits 66318615a (carte hors ligne), 50366934f (paywall refait), e429f81ee (i18n), f18a1a4b3 (audit achat), bb628d42b (échec d'achat dans la vue + VoiceOver, Fermer épinglé, barre d'achat sans texte dessous, noms de formules Cléon), 74b992cb0 (ligne Touch ID en taille accessibilité). PaywallUITests 21/21 verts sur iPhone Duo plié, VaultKit 1 343 tests verts en série, build Mac vert. Reste : éditeur, Utiliser du générateur fait disparaître editor.save (EditorAccessibility, NoSaveSheet, OnboardingAndItem, ItemEditorCards rouges hors charge), lien d'invitation cassé sans toast (RXBridge testErrorShowsToast), audit RX Home Search your items tronqué, revue humaine des traductions de/ko/zh-Hans, ASC (ids, groupe, essai 2 semaines, période de grâce), page somalabs.me/onepass/business (404).
- OP-15 P2 Mode voyage phase B (calendrier) `since:2026-12-04`
  Corriger d'abord le décodeur TravelTrip écrit à la main (M3), puis plan et code de la lecture du calendrier.
  Reste : Vérifier sur appareil : invite d'autorisation du calendrier iPhone et Mac, carte Vol trouvé avec un vrai vol. Phase C (aéroport) à planifier.
- OP-19 P3 Effacement de données courtier et vérification de fuite (type Incogni) `since:2026-12-04`
  Reste : suite confidentialité codée dans la PR #31 (vérif de fuite email côté serveur Soma via HIBP, 593 courtiers en liste signée, mode A lettres de retrait, mode B service géré désactivé par défaut, vue de sur-partage), non fusionnée.
- OP-26 P1 Rotation automatique des clés API (GitHub, Azure, Stripe, OpenAI...) et alertes d'expiration `since:2026-11-29` `done:2026-11-29`
  Reste : CI final de la PR #21, test manuel avec tokens de Quentin, merge
- OP-37 P1 Import des passkeys depuis les autres gestionnaires (CXF/CXP, Bitwarden, 1Password) `since:2026-12-04`
  Reste : clippy OK, build Mac en cours à la fin de la session ; tests non confirmés. Vérifier la sortie des tests avant de passer en Done.
- OP-39 P1 Papiers prêts à présenter : expiration, rappels J-90/J-30, lien mode voyage, hors ligne `since:2026-12-04`
  Reste : PR #33 ouverte, en attente de relecture. Écran Présenter à vérifier à l'œil.
- OP-40 P1 Fiche d'urgence et partage temporaire (tag urgence, Watch, liens qui expirent) `since:2026-12-04`
  Reste : statut inconnu après la session ; vérifier le code et les commits avant de changer la carte.
- OP-41 P1 Onboarding v2 + Live Activity mode voyage (maquette motion-onboarding/cleon) `since:2026-12-08`
  Reste : Quentin réécrit la lettre (DRAFT), relit de/ko/zh-Hans, essai sur iPhone signé (trousseau)
- OP-42 P1 Présence Apple Watch : clé de présence UWB, remplissage sans geste, rythme cardiaque comme preuve de port, signal de contrainte optionnel `since:2026-12-04`
  Reste : PR #34 fusionnée dans main le 2026-12-11. Présence sans geste jugée non faisable si validation App Store visée ; remplacée par « Toucher pour autoriser » sur Watch (même branche, agent relancé, build pas confirmé).
- OP-43 P1 Connexion sans QR : mot de passe seul pour tout compte trouvé dans le trousseau iCloud (perso, serveur Cléon, pro, plusieurs comptes) `since:2026-12-05`
  Reste : agent lancé, rendu non reçu à la fin de la session ; aucun commit code pour cette carte (seul le commit board 119a5b44d). Vérifier les 3 cas (compte serveur Cléon, compte pro, plusieurs comptes) et les tests avant de passer en Done.
- OP-44 P1 Offre payante Cléon activable depuis la base (pro_enabled), comme Soma News `since:2026-12-05`
- OP-46 P1 Déverrouillage Mac par Apple Watch (LAPolicy biometrics or watch) `since:2026-12-11`
  Reste : Commits et PR #34 sous l'ancien ID OP-41 (ID réutilisé par l'onboarding v2). Fusionné dans main le 2026-12-11 (consolidation). Build pas confirmé sur appareil, écran « Apple Watch introuvable » à vérifier.
- OP-47 P1 Watchtower chiffrement post-quantique des sites et agent Changer pour moi `since:2026-12-11`
  Reste : Commits et PR #42 sous l'ancien ID OP-43 (ID réutilisé par la connexion sans QR). Partie A fusionnée dans main le 2026-12-11. Partie B (Changer pour moi) sur feat/change-for-me, PR #44 en brouillon.
- OP-48 P2 Carte bancaire depuis une capture d'écran ou le presse-papiers (iOS) `since:2026-12-11`
  Reste : Commits sous l'ancien ID OP-32 (clone card-scan). Fusionné dans main le 2026-12-11. Tests Rust et VaultKit et build iOS à confirmer, essai sur iPhone, vérifier les 7 langues des chaînes contre docs/i18n.md.
- OP-49 P2 Mac : look Verre liquide dark (direction A) `since:2026-12-11`
  Reste : Commit sous l'ancien ID OP-35 (clone land). Fusionné dans main le 2026-12-11. Revue Quentin ; en-tête de liste en safeAreaBar (vérifier iPad) ; dernière ligne de liste sous le panneau.
- OP-50 P2 Accueil : mise en page 2, page Récents, synchro du fond d'écran `since:2026-12-11`
  Reste : Commits sous l'ancien ID OP-33 (clone land). Fusionné dans main le 2026-12-11, la recherche de OP-38 gardée. Synchro du fond d'écran jamais testée sur un vrai compte iCloud ; E1 contraste titre et avatar ; M2 police, F2 rayons, F6 mots à trancher ; UI tests à relancer.
- OP-52 P1 Cléon iPhone : déverrouillage Face ID lent, retour à l'accueil au changement d'app, mauvais compte en AutoFill `since:2026-12-15`
  Reste : Non commité. Codé et vérifié en tests/simulateur : verrouillage auto par défaut jamais, place gardée, porte ~0,45 s, Face ID 200 ms, splash 0,65 s, liste AutoFill (compte choisi dans l'heure en tête), code 2FA copié après remplissage (réglage), copie code/mot de passe par balayage et appui long. Grâce de verrouillage fixée à 5 min (choix de Quentin, session 2026-12-19). Install iPhone en échec : téléphone indisponible (CoreDeviceError 4016). Reste : install, essai de Quentin, cause QuickType non reproduite, commit.
- OP-54 P1 Issue #47 : retirer les usages classiques seuls (scellement privacy, packs signés, Guarded Kit) `since:2026-12-18`
  Reste : PR #49 poussée sur fix/op-54-pq-hybrid, réponse postée sur #47. Profil privacy en ML-KEM-1024 + X25519 (ancien format refusé), realm en OPGRQ02/OPGRS02, cible fuzz de vérif de signature de pack ajoutée, tests Rust, FFI et Swift verts. Restent : clés de prod à créer par Quentin (nouvelle clé PRIVACY_AGENT_SEAL_KEY 3200 octets avant d'activer le mode B ; clé hybride du pack de sites : pack_sign keygen, secret SITE_PACK_SIGNING_KEY, variable SITE_PACK_PUBLIC_KEY, SitePackStore.publicKey). `rng_guard` à vérifier pour le nouvel encapsulate(). Relecture de PR #49 en attente. Suites SSH et passkeys déplacées vers OP-55.
- OP-55 P1 Clés SSH ML-DSA composites et passkeys ES384 (issue #50) `since:2026-12-18`
  Reste : PR #51 ouverte (base fix/op-54-pq-hybrid), réponse postée sur #50. SSH (ssh-mldsa44-ed25519, ssh-mldsa87-p384) et passkeys ES384 codés et testés. Build Mac OK. Clippy : échec dû au WIP non commité de fill_plan/score.rs, à relancer sans ce WIP. rng_guard : allowlist de la signature ECDSA des clés SSH composites en place (d6308d76d). Reste : relecture de #51, puis la recibler sur main une fois #49 fusionnée. ML-DSA WebAuthn (COSE -48 à -50) hors périmètre.
- OP-56 P2 Banc UX Cleon : test utilisateur et design qui créent les issues (sim Cleon, Mac, extension) `since:2026-12-19`
  Reste : Dry run Mac et extension fait (317cf2c2a). Relire les 62 brouillons de 2026-12-20-1 puis publier; 6 faux positifs sécurité (Crypto, pairing, Secrets on Disk) à trancher; PR feat/ux-bench
- OP-57 P2 Mac verre liquide : pages dans le panneau de contenu `since:2026-12-19`
  Reste : Revue et merge de fix/mac-glass-pages
- OP-59 P2 Nouvelles directions d'icône Cléon (3 styles, modèles image Azure) `since:2026-12-19`
  Reste : direction choisie par Quentin (style verre indigo, voir OP-58). 44 icônes générées sur Azure et placées dans l'app (clair et sombre) ; rien commité ; revue sur appareil à faire.

## Blocked
- OP-6 P1 Déclaration ANSSI et disponibilité en France
  Bloqué : Quentin dépose le dossier (onepass-work/anssi) sur demarche.numerique.gouv.fr et fournit le récépissé ; ensuite ITSEncryptionExportComplianceCode et soumission de la mise à jour.
- OP-29 P0 Test réel du déverrouillage à distance (inscription au Mac puis Face ID)
  Bloqué : Quentin, devant le Mac déverrouillé : Réglages > Développeur > carte iPhone (Approuver aussi sur l'iPhone, Déverrouiller depuis mon iPhone), puis iPhone Réglages > Agents > Approuver les demandes sur cet iPhone.
- OP-2 P1 Refonte accueil et abonnement Soma One `since:2026-11-25`
  Reste : Code Soma One fait (PR onepass + Soma_Backend#9), serveur éteint (SomaOne.serverLive = false). Reste à Quentin : prix, produits ASC, Sign in with Apple, route publique et déploiement du service, clé de signature.
  Bloqué : approuver la route publique /entitlements/v1/* et les prix Soma One (9,99 $ / 89,99 $) avant déploiement et produits ASC
- OP-8 P0 Mac Fill : nouvel App ID et build installé
  Question : Quentin autorise l'installation d'un build avec le helper (enregistre me.quentincaron.onepass.fill sur la team M968YV4J8W), secret de release à créer.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Bloqué : créer l'App ID Developer ID me.somalabs.onepass.fill, son profil et le secret MACOS_PROFILE_FILL_BASE64 (étapes dans docs/security/release-pipeline.md). Le build personnel n'en a pas besoin (profil joker, déjà installé)
- OP-10 P0 Vérifs à la main extension 2FA
  Question : Quentin teste le clic barre d'outils Chrome (capture activeTab), la checklist Firefox du README et la sonde Safari.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Bloqué : lancer npx playwright install chromium puis npm run e2e -- setup-qr ; puis les 7 vérifs à la main du README extension et la sonde Safari signée
- OP-7 P0 Nom Cleon : recherche de marque et domaine
  Question : Quentin confirme le nom Cleon (renommage du 2026-11-26) et lance la recherche INPI/USPTO ; puis renommer App Store Connect, la page /onepass et le dépôt.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Bloqué : recherche INPI, EUIPO et WIPO à faire à la main ou par un conseil (USPTO propre en classes 9/42/45, marques CLEO proches) ; rapport docs/naming/2026-12-04-cleon-name-check.md. Renommage store et dépôt suspendu d'ici là
- OP-60 P1 Installer le nouveau Cleon sur le Mac et réparer la mise à jour nocturne `since:2026-12-21`
  Reste : Décision de Quentin (2026-12-21) : commit et merge du design dans main quand il est prêt, puis installation. Attend le signal du fil OP-58 (797d96ea-6814-4c08-a587-cc0bd274b915) : agents finis, build Mac avec le noyau livré, tests. Ensuite, par le fil d'installation (ffcc1b4f-f52b-44d3-b0db-cf16d4b7ce08) : commits par carte, merge dans le main local sans OP-54 ni OP-55 (PR #49 et #51 pas relues), pas de push sans accord, build signé, installation. L'app en place est encore le build du 9 décembre. Dernière install Mac enregistrée par la mise à jour nocturne : 34ff2f257 (fichier d'état du 27 nov), journal vide depuis le 15 déc : vérifier si la tâche de 04 h tourne encore. Sandbox : pas de quit ni d'ouverture d'app, donc Quentin lance la commande finale. Merge sans OP-54 ni OP-55 contesté : Quentin tranche (voir OP-58).
  Bloqué : quoi suspendre sur le Mac pour les builds (Blender, simulateurs Karla, Soma Flight, Cleon, sessions agents) ; réponse de Quentin attendue, sans elle les builds restent en file.
- OP-58 P1 Passe finale : détection du compte partout, reprise de page, icônes verre indigo, finition UI Mac/iPhone/extension `since:2026-12-21`
  Bloqué : Quentin tranche l'ordre pour OP-54 et OP-55. Chemin 1 : relire et merger PR #49 et #51, puis merger le design. Chemin 2 : merger le design sans elles, combinaison non testée (chiffrement, pont extension). Avant tout commit.
  Reste : Rien n'est commité. Charte premium adaptée au gestionnaire de mots de passe : docs/design-rules.md (écart mesuré : 625 écarts sur 326 fichiers d'app). Règles : docs/design-rules.md, spec docs/superpowers/specs/2026-12-21-account-environment-and-polish-design.md. Périmètre étendu à Settings, Root et Developer. FAIT : 44 icônes verre indigo (Azure), fiche, éditeur, générateur, coffres (build/op58/result-items.json). Agent fiches fini : 14 constats, 14 tickets GitHub, la plupart corrigés ; selon son rapport, builds Mac et iPhone OK et 168 tests DesignKit OK (un test d'image échoué une fois puis réussi, voir OP-61). Captures avant Mac : build/op58/before ; captures avant iPhone pas vérifiées. Passe premium : zone AutoFill, widgets, Watch (27 fichiers) et zone partage, comptes, offre (50 fichiers) rendues par leurs sous-agents, rapports reçus, rien vu à l'écran ni buildé. Zone DesignKit : sous-agent échoué (ECONNRESET), à refaire. Workflow wf_394c53ae-217 et sous-agents items/coffres, phone, core, ext-detect signalés morts, état à relire. 51 fichiers core/ modifiés à 20:23 d'un coup, origine inconnue : à vérifier avant tout build ou commit. Builds : les deux builds premium ont dépassé la limite de 2 h sans résultat ; aucun build vert depuis la passe premium. ENSUITE : passe premium sur Item et Vaults après DesignKit, puis Onboarding, Browse iPhone, Crypto, Scan ; contrôle de Browse Mac, Settings, Root, Developer et de l'extension écran par écran par un agent neuf ; nom Cléon partout ; traductions de, ko, zh ; revue de sécurité ; vérification complète ; captures avant/après (avant : build/op58/before et build/ux-bench/2026-12-20-1/shots) et mots par écran. SIMULATEUR iPhone : rien avant 20 h 30 le 21/12 (publication de Fondation) ; relancer les tests UI échoués entre 15 h 25 et 15 h 31 et entre 16 h 19 et 16 h 38, refaire les captures de ces créneaux ; 5 min à la session demo.nouveautes.app avant nos essais. MESSAGES T3 À ENVOYER (t3_thread_send) : (a) fil 769abb0c-a5d8-4a28-98c1-c76cd6ae8d1a quand l'agent iPhone a rendu ; (b) fil 19207554-0fc8-4074-b13d-46cda6c71fd6 quand toutes les zones ont leur passe et leur rapport, le contrôle neuf est fait, les builds Mac, iOS et extension passent, captures et mots par écran existent, avec écarts restants, exceptions, non fait, résultats, chemins ; le prévenir aussi si le travail s'arrête ou attend Quentin ; dès qu'un build Mac ET un build iOS ont réussi, le lui dire aussi, sans attendre la fin de l'audit (il reprend les rendus Blender) ; (c) fil ffcc1b4f-f52b-44d3-b0db-cf16d4b7ce08 (carte OP-60) quand plus aucun agent ne modifie apple/, core/ ou extension/, le build Mac passe avec le noyau livré (sans dev-fast-kdf) et les tests VaultKit, DesignKit et Rust sont passés ou leurs échecs expliqués. Contenu : fichiers par carte (OP-58, OP-59, OP-52, autres) et fichiers qui mélangent plusieurs cartes ; ce qu'il ne faut pas commiter (essais, captures, .claude/, fichiers d'une autre session) ; échecs connus et cause ; format du coffre inchangé ou non depuis la version du 9 décembre ; dépendance du design aux commits OP-54 et OP-55 (PR #49 et #51 non relues, 12 fichiers en commun, ce fil compte merger sans eux). Ce fil fait les commits, le merge dans main local, le build signé et l'installation : ne pas commiter, ne pas merger, ne pas toucher à /Applications. Après ce message, ne plus modifier le checkout jusqu'à son « fini ». BUILDS : un seul build Mac et un seul build iOS, lancés par la session principale quand les agents ont fini d'écrire ; aucun build complet vert n'existe depuis la passe premium. Vérifier avant que rien ne tient encore l'ancien verrou de scripts/heavy.sh (fichier recréé à 19 h 07). Noyau : apple/scripts/build-core.sh dev suffit pour les builds Mac et simulateur ; le noyau livré (7 cibles, environ 29 min chacune sous charge) dépasse la limite de 2 h d'une commande, le lancer une seule fois sur les sources finales, en plusieurs passages (cargo garde les cibles finies). Rendus : AutoFill, widgets, Watch ; partage, comptes, offre (non buildés, non vus à l'écran). Points à reprendre : build/op58/premium/handoffs.md.

## Todo
- OP-13 P1 Publier 1.0.5 visionOS après la 1.0.3
  visionOS 1.0.3 attend la publication ; créer ensuite la version 1.0.5 avec le build 202611261512 et soumettre.
- OP-16 P2 CI rouge sur main
  Les tests du core bloquent 4 à 6 h et l'émulateur Android adb est instable ; trouver et corriger.
- OP-30 P2 VaultKit : comparer les 144 échecs de tests à main
  Reste : suite complète 1231 tests, 144 échecs (sync, unlock distant, délais), lancés pendant le build Mac, pas comparés à main. Test éditeur `preparedForSaveDropsEmptyAndRel...` échoué une fois, à revérifier isolé.
- OP-51 P2 Page Statistiques : même disposition qu'Aujourd'hui, mieux agencée
  Reste : Demande de Quentin notée le 2026-12-03 sous l'ancien ID OP-34 (clone land) ; pas commencée.
- OP-61 P2 DesignKit : test d'image instable (échec une fois, puis réussite sans changement) `since:2026-12-21`
  Reste : Pas investigué. Relancer le test isolé plusieurs fois, trouver la cause (rendu, délai ou ordre) avant de le corriger.
- OP-62 P2 Page qui explique le calcul du score sur 100 `since:2026-12-21`
  Le widget de score ne garde que la note sur 100 ; l'app n'explique nulle part comment elle est calculée. Ajouter une page d'explication.

## Later

## Done
- OP-12 P1 MCP : le relais survit au verrouillage et se reconnecte `since:2026-11-27` `done:2026-12-04`
  Le relais quitte sans rien dire quand l'app est verrouillée ; l'app doit envoyer une ligne que le relais affiche sur stderr.
- OP-9 P0 Clé de signature du pack de sites et licence CC-BY-4.0 `done:2026-12-04`
  Question : Quentin crée la clé de signature (secret GitHub Actions) et tranche la question juridique CC-BY-4.0 dans un build App Store.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : commit f55963c2b sur feat/p0-batch (PR à fusionner). Clé publique dans l'app, graine seulement dans le secret GitHub site-pack ; CC BY 4.0 gardé avec attribution et lien NOTICE
- OP-11 P0 CLA de la PR publique et pousser les branches locales `done:2026-12-04`
  Question : Quentin signe le CLA sur la PR #7 et dit oui au push de la main locale (key usage log, travel auto, 2FA) et de feat/business-e0-e1.
  Réponse : Décide toi-même : prends l'option la plus prudente et réversible, explique ton choix dans le commit.
  Reste : PR #24 (push/local-main) à fusionner : seul 3fcd634b1 manquait, le reste était déjà sur main. CLA sans objet : la PR #7 est fermée
- OP-17 P3 Coffre haute sécurité verrouillé par YubiKey `since:2026-12-04` `done:2026-12-04`
  Reste : PR #38 fusionnée dans main le 2026-12-11. Tests ciblés passants. Jamais essayé avec une vraie YubiKey.
- OP-18 P3 Transfert sans fil vers un appareil hors Apple (Android, Windows, Linux) `since:2026-12-04` `done:2026-12-04`
  Reste : PR #39 fusionnée dans main le 2026-12-11. Tests ciblés passants. Éléments passés par QR codes chiffrés, ouverture par page web ou `onepass transfer open`. Test bout en bout Android, Windows, Linux à faire.
- OP-38 P2 iPhone: recherche en bas (onglet search iOS 26) `done:2026-12-10`
- OP-36 P2 Panneau compte sous la colonne d'état de l'iPhone Duo plié `done:2026-12-06`
- OP-31 P2 Nouvelle icône Cléon : pavé soft (iOS, Mac, Watch) `since:2026-11-30` `done:2026-11-30`
- OP-27 P1 Gestionnaire d'identité des agents : droits limités dans le temps, vue Mes agents sur iPhone, coupure à distance `since:2026-11-29` `done:2026-11-29`
- OP-14 P2 Documents NFC : passeport (P1) `done:2026-11-27`
  Spec réglée le 2026-11-21, plan écrit (nfc-documents-p1-passport), code pas commencé.
- OP-20 P1 Renommage de l'app en Cleon (nom affiché uniquement) `done:2026-11-26` `7ce3f12e1`
- OP-21 P1 Carte de connexion en un clic dans l'extension `done:2026-11-25` `02aaa5845`
- OP-22 P1 Version 1.0.5 soumise sur iOS et Mac `done:2026-11-26`
- OP-23 P2 Guarded Kit côté client (compte, FFI, CLI, app) `done:2026-11-21` `8581dcaa4`
- OP-24 P2 Spec documents NFC d'identité `done:2026-11-21` `5366ebb28`
- OP-45 P1 Règle d'usage par secret pour les agents IA (durée, portée, approbation, journal)
  Reste : Commits et PR #32 sous l'ancien ID OP-38 (ID réutilisé ailleurs). Fusionné dans main le 2026-12-11 (consolidation). Liste des agents appairés Mac seulement. À vérifier sur appareil iPhone et iPad.
- OP-53 P2 Accueil : titre et avatar sur la même ligne (issue #46) `done:2026-12-16`
  Reste : tailles d'accessibilité AX1 à AX5 et iPhone à encoche non testés. Avatar qui disparaît au scroll (à trancher). Envoi App Store Connect non lancé : numéro de build et identifiants à fournir. Commit cf7258a8f poussé sur main (9598210a7), issue #46 fermée.
