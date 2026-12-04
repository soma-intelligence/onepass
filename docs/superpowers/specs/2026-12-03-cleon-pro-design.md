# Cléon Pro, Famille et Business : offre payante

Date : 2026-12-03. Statut : design approuvé par le fondateur en conversation, section par section (but, forme de paiement, formules, découpage A, prix revus à la hausse, ligne gratuit et payant, architecture, écran de paiement). Spec à relire avant le plan. Carte : OP-34.

## 1. But

Cléon est aujourd'hui gratuit sur l'App Store, sans aucun achat intégré. Cette spec ajoute une offre payante qui finance le projet sans freiner l'adoption.

Règles posées par le fondateur :

1. **Adoption d'abord.** Le gratuit doit suffire pour quitter Mots de passe d'Apple pour Cléon. Le payant vise les gros utilisateurs, les familles et les équipes.
2. **Forme de paiement :** abonnement mensuel et annuel, avec essai sur l'annuel, plus un achat à vie.
3. **Trois formules :** Pro (une personne), Famille (six personnes), Business (organisations).
4. **La sécurité ne se paie jamais.** Alertes de fuite, Emergency Kit, export et suppression de compte restent gratuits. Un abonnement expiré ne verrouille jamais le coffre.

Hors champ : le serveur d'organisation en production (Business est vendu quand il est déployé, voir `docs/superpowers/specs/2026-10-30-enterprise-design.md`), Android et le web, les emails masqués et cartes virtuelles eux-mêmes (déjà spécifiés à part : seul leur niveau est fixé ici), les codes promo et offres de reconquête.

## 2. Grille et prix

Prix de référence en dollars US. Les prix par pays sont fixés dans App Store Connect. L'app affiche toujours le prix du store et n'utilise les prix ci-dessous qu'en secours, bouton d'achat inactif.

| Formule | Mensuel | Annuel | À vie |
|---|---|---|---|
| Gratuit | 0 | 0 | 0 |
| Pro (1 personne) | 3,99 $ | 34,99 $, 14 jours d'essai | 119,99 $ |
| Famille (6 personnes) | 6,99 $ | 59,99 $, 14 jours d'essai | 199,99 $ |
| Business | 6 $ par membre et par mois, facture annuelle | | |

Repères au 2026-12-03, à revérifier avant la mise en vente : 1Password 2,99 $ par mois (individuel) et 4,99 $ (famille), Bitwarden Premium 10 $ par an, Proton Pass Plus autour de 1,99 $ par mois en annuel. Le fondateur a choisi de se placer au niveau de 1Password ou au-dessus. Ce qui le justifie : chiffrement post-quantique, code ouvert, outils pour agents.

### Produits App Store

Un seul groupe d'abonnements, « Cléon », avec deux niveaux : Famille au-dessus de Pro. Le passage de Pro à Famille est donc une montée de niveau gérée par Apple, avec prorata.

| Identifiant | Type | Partage familial |
|---|---|---|
| `me.somalabs.onepass.pro.monthly` | abonnement, niveau Pro | non |
| `me.somalabs.onepass.pro.annual` | abonnement, niveau Pro, offre d'essai 14 jours | non |
| `me.somalabs.onepass.pro.lifetime` | non-consommable | non |
| `me.somalabs.onepass.family.monthly` | abonnement, niveau Famille | oui |
| `me.somalabs.onepass.family.annual` | abonnement, niveau Famille, offre d'essai 14 jours | oui |
| `me.somalabs.onepass.family.lifetime` | non-consommable | oui |

Les identifiants gardent le préfixe `me.somalabs.onepass` : les identifiants persistés ne changent pas avec le nom de l'app (règle du renommage Cléon).

L'essai de 14 jours (7 pour News) tient compte du temps qu'il faut pour changer de gestionnaire de mots de passe et tout importer.

### Business

Vendu hors App Store, à l'organisation, sur somalabs.me avec Stripe et facture annuelle. Apple l'autorise pour les services achetés par une organisation pour ses membres (règle 3.1.3(c), Enterprise Services). Dans l'app, un membre n'achète rien : il rejoint l'organisation et reçoit le niveau Business tant qu'il en fait partie et que l'organisation a payé.

## 3. Gratuit et payant

### Gratuit, sans limite de nombre ni d'appareils Apple

- Coffres et éléments illimités, synchro par l'iCloud de l'utilisateur, sur iPhone, iPad, Mac, Apple Watch et Vision Pro.
- Passkeys, codes 2FA, générateur, remplissage automatique (Safari, apps, Mac partout).
- Watchtower : alertes de fuite, mots de passe faibles et réutilisés, à l'ouverture de l'app.
- Import, export, Emergency Kit, suppression du compte.
- Wi-Fi automatique, À proximité.
- Recevoir un élément ou un coffre partagé.

### Pro

- Partager un élément ou un coffre avec quelqu'un, et le partage par lien.
- Mode Voyage.
- Pièces jointes et documents.
- Emails masqués et cartes virtuelles.
- Outils développeur : agent SSH, serveur MCP, remplissage par agent.
- Watchtower en continu : vérification en arrière-plan et historique.
- Synchro par le serveur Cléon (base de la synchro Android et web plus tard).
- Icônes d'app et fonds d'écran.

Recevoir reste gratuit parce que chaque partage fait découvrir Cléon à quelqu'un d'autre.

### Famille

Pro pour six personnes, plus le coffre familial et la récupération entre proches (`apple/App/Family/`).

### Business

Pro pour chaque membre, plus les organisations, les rôles, la console d'administration, puis le SSO.

### À l'expiration, au remboursement ou à la sortie d'une organisation

- Le coffre reste ouvert et modifiable. Rien n'est supprimé.
- Pièces jointes : visibles et téléchargeables, pas de nouvelle pièce jointe.
- Partages : ceux qui existent restent, pas de nouveau partage.
- Mode Voyage : un voyage en cours se termine proprement. Un coffre caché pour le voyage réapparaît, il n'est jamais perdu.
- Outils développeur : l'agent SSH et le serveur MCP s'arrêtent.
- Synchro par le serveur Cléon : elle bascule sur iCloud, sans perte.
- Icônes et fonds d'écran : retour à ceux par défaut.

## 4. Architecture

### Le niveau du compte : `Entitlement`

Un module dans VaultKit répond à une seule question : quel est le niveau courant (`free`, `pro`, `family`, `business`) ? Trois sources, dans cet ordre de priorité : la plus haute gagne.

1. **StoreKit 2** : `Transaction.currentEntitlements` et `Transaction.updates`, pour Pro et Famille, achetés ou reçus par le partage familial. Transaction vérifiée seulement, sans date de révocation. Le code part de `BoutiquePro` de Soma News (`Soma_News/apple/iOS/SomaNews/Ecrans/Pro/BoutiquePro.swift`).
2. **L'organisation** : le registre signé dit que le membre est actif, et le serveur d'organisation dit que l'abonnement de l'organisation est payé.
3. **Le build** : un build compilé depuis les sources, hors App Store, a tout débloqué. Un réglage de compilation (`CLEON_STORE_BUILD`) active les contrôles dans les builds du store seulement. C'est cohérent avec l'AGPL : on vend l'app du store et le service, pas du code bridé.

### Une table, un point de contrôle

Une table `ProFeature` liste chaque fonction payante (`sharing`, `travelMode`, `attachments`, `maskedEmail`, `developerTools`, `continuousWatchtower`, `cleonServerSync`, `appearance`, `familyVault`, `organizations`) avec le niveau minimum. Chaque fonction appelle `entitlement.allows(.travelMode)` une fois, à son entrée (bouton, action, démarrage de service). Pas de contrôle dans le rendu des vues. La section 3 de cette spec devient cette table, et les tests la vérifient.

### Extensions et autres appareils

- L'app écrit le niveau courant et la date du dernier contrôle dans l'App Group partagé.
- L'AutoFill, l'extension Safari, les widgets et le helper Mac lisent ce cache.
- La Watch le reçoit par la synchro compagnon existante.
- Hors ligne, le dernier niveau connu tient 30 jours, puis le niveau retombe à gratuit (section 3, expiration), sans jamais verrouiller le coffre.

### Cœur Rust

Le cœur (MCP, agent SSH, CLI) ne fait aucun contrôle de paiement. C'est l'app qui démarre ou non ces services selon le niveau. La CLI compilée par soi-même reste libre.

### Business et Stripe

La facturation vit côté serveur d'organisation (le `mailbox` sur Supabase, qui porte déjà les organisations). Un webhook Stripe met à jour le statut de l'organisation (`active`, `past_due`, `canceled`). Après `canceled`, les membres gardent le niveau 14 jours, puis retombent à gratuit. Détail dans le plan Business, pas dans cette spec.

## 5. Écran de paiement et points d'entrée

### Où il apparaît

- Jamais pendant l'onboarding ni au premier lancement.
- Au tap sur une fonction Pro : l'écran s'ouvre avec une phrase qui dit ce qui l'a ouvert (« Le Mode Voyage fait partie de Cléon Pro »).
- Dans Réglages : une carte « Cléon Pro » en haut, qui montre le niveau actuel ou « Passer à Pro ».
- Une seule proposition spontanée dans la vie du compte : après 14 jours d'usage et au moins 20 éléments, une carte fermable sur l'accueil. Jamais de fenêtre bloquante.
- Un badge « Pro » discret sur les fonctions payantes, visible en gratuit.

### L'écran

De haut en bas :

1. La marque, « Cléon Pro », la phrase de contexte.
2. Un sélecteur Pro ou Famille. Famille précise « jusqu'à 6 personnes ».
3. Trois cartes de prix : Annuel (choisi par défaut, badge de remise, « 14 jours gratuits, puis 34,99 $ par an »), Mensuel, À vie.
4. La liste courte de ce qu'on débloque, avec des icônes.
5. Le bouton principal : « Essayer 14 jours gratuits » ou « S'abonner ».
6. « Restaurer mes achats », conditions d'utilisation, confidentialité, texte de renouvellement automatique (obligatoires pour Apple).
7. Un lien « Pour ton équipe » vers la page Business de somalabs.me, sans achat dans l'app.

### Une fois abonné

- La carte des Réglages devient « Cléon Pro · Annuel » avec « Gérer l'abonnement » (`manageSubscriptionsSheet`).
- Accès reçu par la famille : « Cléon Famille, partagé par Camille ».
- Membre d'une organisation : « Cléon Business · nom de l'organisation ».

### Accessibilité et langues

VoiceOver sur chaque carte de prix, Dynamic Type, Réduire les animations respecté. Toutes les chaînes en clés sémantiques (`pro.paywall.*`, `pro.settings.*`), en français, anglais, espagnol et italien, puis allemand, coréen et chinois traduits par machine et marqués à relire (`docs/i18n.md`).

## 6. Tests

- Un fichier StoreKit Configuration `apple/Cleon.storekit` avec les six produits, pour tester au simulateur : achat, essai, montée de Pro à Famille, remboursement, expiration, partage familial.
- Tests unitaires : la table `ProFeature` (chaque fonction et son niveau), l'ordre des sources d'`Entitlement`, le cache de 30 jours hors ligne, l'expiration (coffre jamais verrouillé, voyage terminé proprement, synchro rebasculée sur iCloud).
- Tests UI : ouverture de l'écran depuis une fonction Pro et depuis Réglages, achat avec le fichier StoreKit, restauration, carte « Gérer l'abonnement ».
- Contrôle manuel sur un appareil avec un compte sandbox avant la soumission.

## 7. Étapes de livraison

1. `Entitlement`, la table `ProFeature`, le cache App Group, le fichier StoreKit et les tests.
2. Écran de paiement, carte Réglages, badges, points d'entrée.
3. Verrous sur chaque fonction Pro et comportements d'expiration.
4. Produits dans App Store Connect, textes de revue, captures. Décision du fondateur avant toute création de produit ou soumission.
5. Business : Stripe et webhook côté serveur d'organisation, quand ce serveur est déployé.

## 8. Points ouverts

- Les prix par pays (ASC propose une conversion automatique, à relire pour l'Europe).
- Une remise de lancement ou un prix « fondateur » pour les premiers utilisateurs : non décidé.
- Le nom affiché : l'app montre encore « Cleon » sans accent ; l'écran de paiement suit le renommage quand il reprend.
