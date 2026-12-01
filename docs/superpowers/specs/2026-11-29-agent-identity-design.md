# Cleon : gestionnaire d'identités des agents (OP-27)

Date : 2026-11-29
Statut : implémentée sur `feat/agent-identity` (clone `onepass-work/agents`), non poussée. Décision du fondateur le 2026-11-29 : « on met tout en place, développe tout et on en parle après ». Pas de validation section par section : les rulings ci-dessous sont pris pour avancer et listés pour la revue.
Portée : au-dessus de `2026-10-26-mcp-ssh-hardening-design.md` (registre des clients, autorisations, limites, journal signé), `2026-10-28-agent-ready-design.md` (approbation et déverrouillage à distance par CloudKit) et `2026-11-14-key-usage-log-design.md`.

## 1. Compréhension

Aujourd'hui un agent (client MCP, client SSH, CLI) est une ligne du registre signé `clients.json` : identité de code vérifiée, libellé, portées par coffre ou clés SSH, date d'appairage. Les autorisations courtes (5 à 60 min) vivent à part dans `grants.json`. Le titulaire peut désappairer depuis Réglages > Développeur du Mac, mais :

- un appairage n'expire jamais ;
- les connexions ouvertes continuent jusqu'au prochain appel (le registre est relu à chaque appel, mais la session du relais reste ouverte) ;
- l'iPhone ne voit pas les agents et ne peut rien couper ;
- rien ne montre d'un coup d'oeil qui a fait quoi récemment.

Ce que la carte OP-27 demande : chaque agent appairé devient une identité de premier rang, avec nom, identité de code vérifiée, portées (coffres, items, actions), bail limité dans le temps (renouvellement soumis à approbation), dernière activité, interrupteur d'arrêt. Sur le Mac, une vue « Agents » dans Réglages > Développeur. Sur l'iPhone, Réglages > Agents > « Mes agents » avec chaque agent, ses portées, son bail, « Révoquer » et « Couper tous les agents », envoyés en messages signés par le canal CloudKit existant ; le Mac applique tout de suite (connexions du relais fermées, autorisations effacées). Une ligne de journal pour chaque octroi, renouvellement, révocation.

## 2. Approches

1. **Étendre le registre existant (retenue).** Le bail est un champ du `ClientRecord`, la vue « agent » est calculée à la lecture (registre + autorisations + journal + connexions), l'iPhone reçoit un instantané signé du Mac.
2. Nouveau registre « identités » à côté de `clients.json`. Deux sources de vérité, migration, et les gardes MCP et SSH devraient lire les deux.
3. Identités synchronisées dans le coffre (enregistrement signé par la clé du compte, comme la liste des approbateurs). Visible partout sans message dédié, mais un agent est propre à un Mac (identité de code locale, socket local) et la liste des appareils montre déjà la limite : une révocation doit être appliquée par le Mac qui sert l'agent.

Ruling: étendre `clients.json` - une seule source pour les gardes, aucun nouveau fichier signé, les anciennes lignes se lisent sans changement - coût si faux : déplacer le bail dans un fichier à part, les gardes ne changent que leur lecture.

## 3. Modèle

### 3.1 Bail

`ClientRecord` gagne deux champs optionnels, omis quand absents (les registres écrits avant restent identiques octet pour octet) :

```
lease_granted_at: Option<i64>   // début du bail en cours (appairage ou renouvellement)
lease_expires_at: Option<i64>   // fin du bail ; None = appairage ancien, sans échéance
```

- Un nouvel appairage (invite du Mac, « Choisir un programme », CLI) reçoit un bail de `lease_days` jours (réglage du Mac, 30 par défaut, choix 1, 7, 30, 90).
- Un enregistrement sans bail (appairé avant cette version) garde son comportement : il n'expire pas. La vue Agents le montre « Sans échéance » et propose « Limiter à 30 jours ». Ruling: pas de migration automatique - imposer un bail à tous les agents existants les couperait le jour de la mise à jour, sans geste du titulaire - coût si faux : une ligne de migration à l'ouverture.
- `ClientRecord::lease_state(now)` : `Unbounded`, `Active { expires_at }`, `Expired { expired_at }`.
- Un bail expiré vaut refus avant tout accès : MCP et SSH répondent `lease_expired` (nouvelle issue du journal `OUTCOME_LEASE_EXPIRED`), comme un client non appairé mais avec un message qui dit quoi faire (« lease expired: approve the renewal on your Mac or iPhone »). Les portées et les autorisations ne sont pas lues.

### 3.2 Renouvellement

- Déclenché quand un agent dont le bail a expiré se connecte (admission du relais) ou fait un appel refusé pour bail expiré. Une seule question à la fois par agent, et 10 min sans question après un refus (même règle que l'appairage).
- La question passe par la course d'approbation habituelle (`FfiDeveloperUi::approve`) : panneau du Mac et iPhone en parallèle, code de confirmation, `strong_required` (Touch ID sur le Mac, Face ID sur l'iPhone), `remember_allowed = false`. Action `renew_lease`, détails : agent, identité, durée demandée.
- Accord : `lease_granted_at = now`, `lease_expires_at = now + lease_days`. Journal `client_lease_renewed` avec `approved_on`. Refus ou délai : `client_lease_renewal_denied`.

Ruling: renouvellement par la course d'approbation et non par l'invite d'appairage - l'invite d'appairage est sur le Mac seulement, la course atteint l'iPhone, et un renouvellement porte le même poids qu'un appairage, d'où l'authentification forte - coût si faux : un geste fort de plus par mois et par agent.

### 3.3 Suspension et arrêt

- **Suspendre un agent** : `lease_expires_at = now` (et `lease_granted_at` inchangé), autorisations de l'agent révoquées, connexions fermées. L'agent revient seulement par un renouvellement approuvé.
- **Révoquer un agent** : désappairage existant (`ClientRegistry::unpair`), autorisations révoquées, connexions fermées. Il faut l'appairer de nouveau.
- **Couper tous les agents** : tous les baux mis à `now` (y compris les « sans échéance », qui reçoivent alors un bail expiré), toutes les autorisations révoquées, toutes les connexions MCP fermées. Chaque agent revient par un renouvellement approuvé.

Ruling: l'interrupteur suspend au lieu de désappairer - couper tout doit être sans hésitation, donc sans perte : reprendre un agent coûte une approbation, pas un appairage complet et ses portées - coût si faux : un agent suspendu reste listé ; « Révoquer » reste là pour l'effacer.

En mémoire, comme pour les désappairages poussés aux serveurs (`ClientRegistryLoader::apply_unpairs`), le chargeur retient les suspensions : `apply_suspensions(at, client: Option<id>)`. Un enregistrement dont `lease_granted_at` (ou `paired_at` sans bail) est antérieur ou égal à une suspension retenue est vu expiré, même si un registre plus ancien est restauré sur le disque pendant que le processus tourne.

### 3.4 Connexions vivantes

`GuardState` (un par dossier de données et par compte, partagé par les réglages et les serveurs du processus) gagne un registre des connexions : numéro, surface, identifiant du client, et une fonction qui ferme la connexion. Le serveur MCP de l'app y inscrit chaque session de relais dès que son client est connu et l'en retire à la fin. Suspendre, révoquer ou couper ferment les connexions concernées (`shutdown` des deux sens du socket) : le relais voit la fin, le client MCP aussi.

Côté SSH, une connexion d'agent SSH vit le temps d'une opération et relit le registre à chaque requête : le bail y est vérifié à chaque requête, aucune connexion n'est retenue.

### 3.5 Vue « agent »

Calculée à la demande par le FFI (`Session::agents(data_dir)`), jamais stockée :

```
FfiAgent { id, surface (mcp | ssh), label, signed, code (kind, équipe, identifiant ou chemin),
  paired_at, lease: { granted_at, expires_at, state }, scopes: [ { vault_id, vault_name, scopes } ],
  ssh_keys: Option<[empreinte]>, grants: [FfiGrant], connections: u32,
  last_activity_at: Option<i64>, last_action: Option<String>, actions_30d: u32 }
```

- Dernière activité : la dernière ligne du journal signé dont `client_id` est l'agent (identité vérifiée), et le nombre de lignes des 30 derniers jours. Ruling: le journal signé plutôt que le journal d'usage des clés - les lignes d'usage des clés portent le nom que le client déclare à `initialize`, pas son identité vérifiée, et deux agents peuvent se dire « claude-code » - coût si faux : aucun, le journal d'usage reste affiché sur chaque item.
- Les noms de coffres sont résolus par la session ouverte ; aucun titre d'item, aucun champ, aucune valeur.

## 4. iPhone : « Mes agents »

### 4.1 Instantané signé (Mac vers iPhone)

Nouveau type de message `RemoteKind::AgentRoster` (ajouté en fin d'énumération, index 6), Mac vers téléphone, même enveloppe (signature hybride du Mac, corps scellé pour la clé KEM du téléphone).

- Corps : `action = "agent_roster"`, `details` = une ligne `("agent", json)` par agent (64 au plus, la limite existante des corps), `json` = `{ id, surface, label, signed, code, paired_at, lease_expires_at, lease_state, scopes: [[vault_name, [scope]]], grants, connections, last_activity_at }`. Pas de valeur, pas de titre d'item.
- Durée de vie : jusqu'à 7 jours (`ROSTER_TTL_SECS`), contre 60 s pour une demande. `check_header_times` prend la limite du type.
- Transport : enregistrement CloudKit `roster-<mac>-<phone>` (le Mac le remplace à chaque envoi), champ `to` en clair = `<phone>:agents`. L'abonnement de l'iPhone filtre `to == <phone>` : un instantané ne déclenche aucune notification. L'iPhone lit `<phone>:agents` quand il ouvre Réglages > Agents.
- L'iPhone vérifie signature, destinataire et type, refuse un instantané plus ancien que le dernier gardé pour ce Mac (`created_at` monotone par Mac, dans le méta local), et ne le passe pas dans la garde anti-rejeu des demandes (il le relit à chaque ouverture). Il garde le dernier corps vérifié par Mac et l'affiche, avec l'heure de l'instantané (« État au … »).
- Le Mac envoie un instantané à chaque téléphone approbateur : à l'ouverture du coffre, après chaque changement (appairage, portées, bail, révocation, arrêt), et toutes les 15 min tant que le coffre est ouvert et qu'un serveur tourne.

Ruling: instantané poussé par le Mac plutôt que lecture à la demande - le Mac peut être verrouillé ou en veille quand le titulaire regarde son téléphone, et l'instantané dit alors « État au … » - coût si faux : un état vieux de 15 min au pire.

### 4.2 Ordres signés (iPhone vers Mac)

Deux nouveaux avis, téléphone vers Mac, à la suite de `Lock` et `ForgetUnlock` :

- `RemoteKind::RevokeAgent` (index 7) : `targets = [client_id]`, `action = "revoke_agent"`, `details = [("mode", "revoke" | "suspend")]`.
- `RemoteKind::StopAllAgents` (index 8) : corps vide, `action = "stop_all_agents"`.

- Comme `Lock` : signés par un téléphone actif de la liste des approbateurs, adressés à ce Mac, expiration 60 s avec la tolérance d'horloge, anti-rejeu par la garde des avis du Mac. Aucun Face ID (ils retirent des droits, ruling 13.3 de agent-ready). L'iPhone demande une confirmation à l'écran avant l'envoi.
- Le Mac applique tout de suite s'il est déverrouillé ou en fenêtre agents seulement : suspension, révocation ou arrêt (3.3), lignes de journal avec `approved_on = phone:<device_id>`, nouvel instantané.
- Mac verrouillé : le coeur ne peut pas signer le registre. L'ordre est gardé dans les réglages locaux du Mac (identifiant du client et heure, aucune donnée du coffre), la porte du Mac verrouillé refuse aussitôt ces agents (aucune demande de déverrouillage au téléphone pour eux), « Couper tous les agents » désarme la porte, et l'ordre est appliqué à la prochaine ouverture (complète ou agents seulement) avant le démarrage des serveurs.
- Ancien Mac : il ne connaît pas l'index 7 ou 8, le décodage postcard échoue, le message reste non réclamé et expire. L'iPhone affiche « Envoyé » et attend l'instantané suivant pour afficher « Fait ».

### 4.3 Réception côté Mac déverrouillé

Le Mac ne lisait le canal que pendant une demande ou une fenêtre agents seulement. Nouveau consommateur `AgentControl` (priorité `notice`) sur la boîte aux lettres du Mac, réveillé par : l'ouverture du coffre, l'activation de l'app, une poussée silencieuse CloudKit (nouvel abonnement silencieux du Mac, `to == <mac>`, `shouldSendContentAvailable`, aucune alerte), et une lecture de 6 s toutes les 60 s tant que le coffre est ouvert et un serveur tourne. Délai au pire : 60 s sans poussée, quelques secondes avec.

## 5. Interface

- **Mac, Réglages > Développeur > Agents** (nouvelle section, au-dessus de « Clients appairés », qu'elle remplace pour la lecture) : bouton rouge « Couper tous les agents » avec confirmation ; puis une carte par agent : nom, badge « Vérifié » ou « Non signé », identité (équipe et identifiant, ou chemin), surface, bail (« Expire dans 12 jours », « Expiré », « Sans échéance »), dernière activité (« il y a 3 min · run_with_secrets »), connexions ouvertes, portées par coffre, autorisations en cours ; actions « Renouveler » (geste fort local), « Suspendre », « Révoquer » (confirmation). Réglage « Durée des baux » (1, 7, 30, 90 jours).
- **iPhone, Réglages > Agents > Mes agents** : une section par Mac (« État au 14:32 »), une ligne par agent (nom, badge, bail, dernière activité) ; écran détail avec portées et autorisations ; « Suspendre », « Révoquer » ; en bas « Couper tous les agents » (rouge, confirmation). Après envoi : « Envoyé à <Mac> », puis « Fait » quand l'instantané suivant le montre.
- Textes en français tutoyé, anglais, espagnol et italien (`Localizable.xcstrings`), styles de la refonte (cartes, `PageHeader`), liste de contrôle `ios-premium-checklist.md` : états vide, chargement, erreur, retour haptique sur l'envoi, accessibilité (libellés VoiceOver des badges et du bail), Dynamic Type.

## 6. Journal

Nouvelles actions des lignes de réglage (`audit_admin`), toutes avec `client_label` = l'agent et, quand l'ordre vient du téléphone, `approved_on = phone:<id>` :

| Action | Quand |
|---|---|
| `client_paired` (existant) | appairage, avec bail |
| `client_lease_renewed` | renouvellement approuvé (`approved_on` = où) |
| `client_lease_renewal_denied` | renouvellement refusé ou sans réponse |
| `client_lease_limited` | bail posé sur un agent sans échéance |
| `client_suspended` | suspension (Mac ou téléphone) |
| `client_unpaired` (existant) | révocation (Mac ou téléphone) |
| `agents_stopped` | interrupteur (Mac ou téléphone) |
| `grants_revoked` (existant) | autorisations effacées |

Issue nouvelle des appels : `lease_expired`.

## 7. Modèle de menace, ajouts

| Attaquant | Capacité | Défense |
|---|---|---|
| A5 (CloudKit hostile) | Forge, rejoue, retient un ordre ou un instantané | Signés par un appareil de la liste ; avis à 60 s avec anti-rejeu ; instantané monotone par Mac. Retenir un ordre de révocation retarde la coupure : le titulaire voit « Envoyé » sans « Fait », et peut couper sur le Mac. |
| A10. Agent qui veut rester | Se reconnecte en boucle après une suspension | Bail expiré refusé avant tout accès ; renouvellement limité à une question par agent et 10 min après un refus ; le refus est tenu en mémoire contre un registre restauré. |
| A11. Faux instantané | Montre au titulaire une liste d'agents rassurante | Signature du Mac vérifiée par le coeur avant tout affichage. |

Risque résiduel : l'instantané montre l'état du Mac à son heure, pas en direct ; un agent qui agit entre deux instantanés n'apparaît qu'au suivant.

## 8. Tests

- `onepass-guard` : bail (état, expiration, sérialisation sans champ identique à l'ancienne), suspension retenue par le chargeur contre un registre restauré.
- `onepass-mcp`, `onepass-ssh-agent` : appel refusé `lease_expired` sans lire les portées ni demander, appel servi après renouvellement.
- `onepass-core::remote` : aller-retour `AgentRoster` (durée de vie 7 jours acceptée pour ce seul type, refusée pour les autres), `RevokeAgent` et `StopAllAgents` du téléphone vers le Mac, refus d'un instantané signé par un téléphone, d'un ordre signé par un Mac, d'un ancien index inconnu (un message encodé avec un index futur est refusé proprement).
- FFI : `agents()` (bail, activité tirée du journal, connexions), suspension et arrêt qui ferment les connexions et effacent les autorisations, renouvellement par un approbateur scripté, instantané ouvert par le téléphone et refus d'un plus ancien, ordres appliqués avec ligne de journal `approved_on = phone:<id>`.
- Swift (VaultKit) : `AgentControl` avec `InMemoryRemoteChannel` (ordre appliqué, ordre gardé Mac verrouillé puis appliqué à l'ouverture), `PhoneAgents` qui lit l'instantané.
- Modèle formel : `formal/proverif/agent_control.pv` (authenticité des ordres et de l'instantané, variante cassée sans vérification de signature).
- Vrai matériel seulement : délai de la poussée silencieuse sur le Mac, écran iPhone, VoiceOver.

## 9. Hors périmètre

- Agents d'un autre Mac vus depuis ce Mac (chaque Mac montre et gère les siens ; l'iPhone les voit tous).
- Baux par portée ou par coffre (un bail par agent).
- Portées par item : les portées restent par coffre (`metadata`, `use`, `write`, `reveal`, `totp`) ; « items » de la carte se lit comme « coffres et actions », ruling pour ne pas toucher à la politique signée.
