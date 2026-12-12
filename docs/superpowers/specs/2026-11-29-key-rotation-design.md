# Cleon : rotation automatique des clés API et alertes d'expiration (OP-26)

Date : 2026-11-29
Statut : construit sur `feat/key-rotation` (consigne de Quentin : « on met tout en place, développe tout et on en parle après »). Les rulings ci-dessous sont pris pour avancer ; Quentin les relit et peut couper.
Specs lues : secrets pour développeurs (`2026-10-30-dev-secrets-aliases-design.md`), journal d'usage des clés (`2026-11-14-key-usage-log-design.md`), Guarded Kit (`2026-11-20-guarded-kit-design.md`), `AGENTS.md`.

Note de vocabulaire : la « rotation v2 » du dépôt (`repo::rotate`, `onepass-ffi/src/rotation.rs`) fait tourner les clés du compte Cleon. Cette spec parle d'autre chose : la rotation des secrets que l'utilisateur range chez des tiers (GitHub, OpenAI, Stripe, Azure). Le code dit donc `secret_rotation` partout, jamais `rotation` seul.

## 1. Ce qui existe déjà

| Élément | Où | Usage ici |
| --- | --- | --- |
| Item API Credential : `key`, `secret`, `client_id`, `created_on`, `expires_on`, `console_url` | `model/templates.rs` | la valeur qui tourne et ses dates |
| `Item::rotate_every_days` | `model/item.rs` (déjà dans la forme serde de l'item) | l'intervalle de rotation, sans nouveau champ de format |
| Watchtower `expired`, `expiring` sur `expires_on` | `watchtower/checks.rs` | alerte d'expiration, déjà là |
| Watchtower `dormant` (clé non utilisée depuis 90 jours, journal d'usage) | `watchtower/checks.rs` | troisième demande de la carte, déjà là |
| Journal d'usage des clés | `model/key_use.rs` | inchangé |
| Client HTTPS TLS 1.3 du mailbox, `OpaquePost` du Guarded Kit | `onepass-mailbox/src/http.rs` | modèle du transport des fournisseurs |

Manquait : la rotation elle-même, la politique par item, l'historique, un contrôle « rotation due » et l'interface.

## 2. Principes

1. **Le noyau ne fait pas de réseau** (spec secrets, principe 1). Le moteur `onepass_core::secret_rotation` construit les requêtes et lit les réponses ; il parle à un trait `Http` que l'appelant fournit. La CLI et la FFI passent `onepass_mailbox::ProviderHttp` (même agent `ureq` que le mailbox : TLS 1.3, racines web, aucune redirection, 30 s). Les tests passent un faux transport scripté : aucun appel réel à un fournisseur.
2. **Aucun changement de format.** La politique et l'historique vivent dans des sections de l'item (les sections sont libres, un vieil item reste lisible, une vieille app affiche ces sections comme des champs ordinaires). L'intervalle utilise `rotate_every_days`, déjà sérialisé. Le journal de l'item reçoit des `FieldChanged` existants, aucune nouvelle variante.
3. **Aucune valeur secrète dans un journal.** `Debug` de toutes les structures du moteur masque les en-têtes et les corps. Les erreurs portent un code (`issue_failed`, `verify_failed`...) et un statut HTTP, jamais un corps de réponse. Les tests vérifient qu'aucune valeur factice n'apparaît dans les erreurs et les rapports.
4. **La nouvelle valeur ne repasse jamais la FFI vers l'app** et ne sort jamais par le MCP. Seule exception assumée : en mode assisté, l'utilisateur colle la nouvelle clé dans l'app, qui la donne au noyau (même chemin qu'une édition d'item).
5. **Rien n'est perdu sur un échec.** Ordre : émettre, vérifier, enregistrer l'item, révoquer l'ancienne. Une vérification qui échoue révoque la nouvelle clé (rollback) et laisse l'item intact. Un enregistrement qui échoue révoque aussi la nouvelle. Un plantage entre l'émission et l'enregistrement laisse au pire une clé orpheline chez le fournisseur ; l'ancienne marche toujours.

## 3. Modèle

### 3.1 Politique et état : section `secret_rotation`

| Champ (id) | Type | Sens |
| --- | --- | --- |
| `rotation_provider` | Menu | `github_pat`, `github_app`, `openai`, `stripe`, `azure`, `manual` |
| `rotation_admin` | Lien vers un item | l'item qui tient l'accès d'administration du fournisseur (absent : l'item lui-même, utile pour Azure) |
| `rotation_field` | Texte | champ qui tourne (défaut `key`, `secret` pour Azure) |
| `rotation_warn_days` | Nombre | jours d'avance de l'alerte (défaut 14) |
| `rotation_grace_days` | Nombre | jours pendant lesquels l'ancienne valeur reste valide et gardée (défaut 7, 0 = révocation immédiate) |
| `rotation_last` | Date | dernière rotation réussie |
| `rotation_key_id` | Texte | id de la clé courante chez le fournisseur (compte de service OpenAI, `keyId` Azure) |
| `rotation_status` | Texte | `ok`, `failed:<code>`, `manual_revoke` |
| `rotation_param_<nom>` | Texte | paramètres du fournisseur (`project_id`, `tenant_id`, `app_object_id`, `installation_id`, `verify_url`) |

L'intervalle est `Item::rotate_every_days` (aucun : pas de rotation planifiée, seulement à la demande).

### 3.2 Historique : sections `secret_rotation_prev_<n>`

Une section par version remplacée, `n` croissant : `value` (Masqué), `key_id`, `replaced_on` (Date), `revoke_after` (Date), `revoked` (`yes`, `manual`, vide). Après révocation, la valeur est effacée et la section reste comme trace. On garde 5 sections ; au-delà, les plus anciennes déjà révoquées partent.

Ruling : historique dans des sections plutôt que dans une nouvelle remorque (`trailer`) - aucun changement de format, la synchronisation et le chiffrement viennent avec l'item, une app ancienne ne casse pas - coût si faux : les sections se voient dans une app ancienne et dans l'export, et un agent qui lit l'item lit aussi l'ancienne valeur pendant la période de grâce (même droit que sur la clé courante).

## 4. Moteur

`secret_rotation::rotate(target, admin, http, clock, supplied, save)` :

1. lit la politique ; refuse un item sans fournisseur ;
2. **émet** : le fournisseur crée une clé (mode automatique) ou prend la valeur collée (mode assisté) ;
3. **vérifie** : appel authentifié avec la nouvelle valeur (Azure : jusqu'à 6 essais espacés, la propagation d'un secret prend du temps) ;
4. échec : **rollback** (révocation de la clé émise), statut `failed:verify_failed`, l'item garde l'ancienne valeur ;
5. écrit la nouvelle valeur, `created_on`, `expires_on` quand le fournisseur la donne, `rotation_last`, `rotation_key_id`, et pousse l'ancienne dans l'historique ;
6. appelle `save` ; échec : rollback ;
7. grâce à 0 : révoque l'ancienne tout de suite ; sinon `revoke_due` le fera quand `revoke_after` est passé (CLI `rotate --due`, app au lancement).

`revoke_due` révoque les versions échues, efface leur valeur, puis demande un `save`. Un fournisseur sans révocation par API marque `manual` et Watchtower le signale.

### 4.1 Fournisseurs

| Fournisseur | Émission | Vérification | Révocation | Admin |
| --- | --- | --- | --- | --- |
| `openai` | `POST /v1/organization/projects/{project_id}/service_accounts` : nouveau compte de service, sa clé dans `api_key.value` | `GET /v1/models` avec la nouvelle clé | `DELETE .../service_accounts/{id}` | clé admin (`sk-admin-...`) dans `key` |
| `azure` | jeton `client_credentials` de l'admin, puis `POST /v1.0/applications/{app_object_id}/addPassword` (`secretText`, `keyId`, `endDateTime`) | jeton `client_credentials` avec `client_id` de l'item et la nouvelle valeur | `POST .../removePassword` `{keyId}` | principal de service avec `Application.ReadWrite.OwnedBy` (`client_id`, `secret`), ou l'item lui-même |
| `github_app` | JWT RS256 signé par la clé privée de l'App, puis `POST /app/installations/{installation_id}/access_tokens` | `GET /installation/repositories` | `DELETE /installation/token` avec l'ancien jeton | item de l'App : `client_id` = id de l'App, `secret` = clé privée PEM |
| `github_pat` | assisté : GitHub n'a pas d'API pour créer un PAT fin | `GET /user` ; l'en-tête `github-authentication-token-expiration` remplit `expires_on` | manuelle (lien vers les réglages) | aucun |
| `stripe` | assisté : les clés restreintes se créent au tableau de bord ; l'API v2 `iam/api_keys` est en preview, réservée aux Stripe Apps, et chiffre le secret en JWE | `GET /v1/balance` : 200 ou 403 (clé restreinte sans ce droit) = authentifiée, 401 = refusée | manuelle (lien vers le tableau de bord) | aucun |
| `manual` | assisté | `verify_url` si donné (`GET`, `Bearer`, 2xx attendu), sinon aucune | manuelle | aucun |

Ruling : Stripe et PAT GitHub en mode assisté plutôt qu'un appel non documenté - un gestionnaire de mots de passe ne doit pas casser une intégration de paiement sur une API preview - coût si faux : l'utilisateur colle la clé lui-même ; quand l'API v2 de Stripe sera ouverte, le fournisseur passe en automatique sans changer le modèle.

## 5. Surfaces

- **CLI** : `onepass rotate <ref>` (lit la nouvelle valeur sur stdin pour un fournisseur assisté, `--value-stdin`), `onepass rotate --due [--dry-run]` (fait tourner les items dus et révoque les versions échues), `onepass rotate set <ref> --provider ... [--admin <ref>] [--every <jours>] [--warn <jours>] [--grace <jours>] [--param k=v]...`, `onepass rotate status <ref>` (jamais de valeur).
- **MCP** : outil `rotate_secret { ref }`. Il ne rend que le statut, la date et les dates d'expiration. Un fournisseur assisté est refusé (il faudrait une valeur). L'agent obtient la nouvelle valeur seulement par `run_with_secrets`. L'outil exige la portée d'écriture sur l'item et passe par l'approbation comme toute écriture.
- **FFI** : `secret_rotation_info`, `secret_rotation_set_policy`, `secret_rotation_rotate`, `secret_rotation_run_due`, `secret_rotation_reminders`. Aucune ne rend de valeur.
- **Watchtower** : nouveaux contrôles `rotation_due` (intervalle dépassé, ou dans la fenêtre `rotation_warn_days`), `rotation_failed` (dernier essai en échec, ou ancienne version à révoquer à la main). `expiring` lit `rotation_warn_days` quand l'item en a un. `dormant` inchangé.
- **Apps Apple** : carte « Rotation » sur l'item API Credential (fournisseur, intervalle, dernière rotation, prochaine échéance, bouton « Faire tourner maintenant », historique sans valeurs), éditeur de politique, cartes Watchtower, notifications locales (UNUserNotificationCenter) programmées à `warn_days` avant l'expiration ou l'échéance, recalculées au déverrouillage. Les sections `secret_rotation*` ne s'affichent pas dans le rendu générique.

## 6. Menaces

| Menace | Parade | Limite |
| --- | --- | --- |
| Fuite par journal | masquage `Debug`, erreurs sans corps, tests | un fournisseur qui renvoie la clé dans un message d'erreur : le corps n'est jamais lu dans l'erreur |
| Agent qui veut la nouvelle clé | MCP ne rend que des dates | `run_with_secrets` lui donne la valeur dans l'environnement du programme, comme avant |
| Clé admin volée | elle vit dans le coffre, chiffrée, comme toute clé | qui ouvre le coffre a l'admin ; conseiller une portée minimale (`Application.ReadWrite.OwnedBy`, compte admin OpenAI restreint) |
| Rotation interrompue | ordre émettre, vérifier, enregistrer, révoquer | clé orpheline chez le fournisseur après un plantage |
| Deux appareils qui tournent en même temps | `save_item` rejette un conflit (`Error::Conflict`) : le second fait un rollback | deux clés émises une fois, une seule gardée |

## 7. Hors périmètre, pour plus tard

- Clés de déploiement SSH GitHub (`POST /repos/{o}/{r}/keys`) : fournisseur facile, pas demandé.
- Stripe automatique par l'API v2 quand elle sortira de preview.
- Rotation planifiée en arrière-plan sur iPhone (BGTaskScheduler) : la v1 tourne au déverrouillage et à la demande ; le Mac et la CLI (`rotate --due` dans un `launchd`) couvrent le planifié.
- Mise à jour des environnements et des paquets CI qui citent la clé (spec secrets 4.5) : le lien d'item suit déjà, les paquets scellés demandent un `reseal`.
