# Cleon : approbation sur l'iPhone des actions d'agents hors du coffre (OP-28)

Date : 2026-11-29
Statut : implémentée sur `feat/agent-identity` au-dessus d'OP-27, non poussée. Même décision du fondateur : tout construire, revue ensuite.
Portée : réutilise la course d'approbation de `2026-10-28-agent-ready-design.md` (panneau du Mac et iPhone, code de confirmation, Face ID, journal signé) pour des actions qui ne touchent pas le coffre : `git push` sur `main`, un déploiement, une commande `az`, une migration, un paiement en ligne de commande.

## 1. Compréhension

Les agents de code (Claude Code, Codex) lancent des commandes irréversibles. Le titulaire veut que certaines ne partent qu'après un geste sur son téléphone, avec le même niveau de preuve qu'une demande de secret : notification, écran de détail déchiffré et signé, code de confirmation affiché aussi côté agent, Face ID, ligne de journal signée qui nomme l'approbateur. Rien ne s'approuve tout seul : pas d'autorisation mémorisée, pas de règle « toujours autoriser ».

## 2. Approches

1. **Outil MCP `request_approval` dans le serveur existant, et une commande qui le joue (retenue).** Le relais de l'app gagne `onepass-mcp approve`, qui ouvre une session MCP vers l'app et appelle l'outil ; `onepass approve` (CLI) lance ce relais. Les hooks appellent la commande.
2. Nouveau socket et nouveau protocole pour les approbations seules. Une deuxième surface à durcir (identité du pair, limites, journal) pour la même chose.
3. Réutiliser `RemoteKind::Approve` avec une action spéciale. Un ancien iPhone afficherait l'action comme une demande de secret, sans le dire.

Ruling: outil MCP et commande sur le relais - l'identité du client, l'appairage, le bail (OP-27), les limites et le journal s'appliquent sans code nouveau, et un agent coupé ne peut même plus demander - coût si faux : la commande ouvre une session MCP par approbation (quelques millisecondes).

Ruling: type de message dédié `RemoteKind::ExternalAction` - un ancien iPhone le refuse proprement au décodage (index inconnu) au lieu de l'afficher comme une demande de secret, et le nouvel iPhone montre « Action hors du coffre » - coût si faux : aucun, le Mac a toujours son panneau.

## 3. Protocole

- `RemoteKind::ExternalAction` (index 9), Mac vers téléphone, même en-tête, même scellement, même réponse `RemoteResponse` que `Approve`. Corps : `action = "external_action"`, `details` = `("action", texte)` puis les détails donnés (12 au plus), puis `("reason", raison)` si elle est donnée (clés fixes en anglais, traduites par les apps), `targets` vide, `remember_allowed = false`, `strong_required = true`, `confirm_code` = les 4 lettres.
- Le téléphone refuse `Grant5m` pour ce type : `seal_remote_response` répond `Denied | Once` seulement. Le Mac ramène de toute façon une autorisation à `AllowOnce` (`remember_allowed = false`).
- `strong_required` : Touch ID ou mot de passe de session sur le Mac, Face ID (`.biometryCurrentSet`) sur l'iPhone, comme `reveal_secret`.
- Texte de la notification : inchangé, générique (« Demande d'un agent sur <Mac> »). L'action n'est que dans le corps scellé.

## 4. Outil MCP `request_approval`

```
request_approval { action: string (1 à 200 caractères), details?: [{label, value}] (12 au plus, 64 et 200 caractères),
                   reason?: string (200 caractères) }
-> { approved: true, approved_on: "mac" | "phone:<id>" }   ou   isError "denied by the user"
```

- Ordre des gardes : schéma, canal de contrôle, appairage et bail (OP-27), limites de débit (une invite), blocage après refus, journal utilisable, puis la course d'approbation. Aucune portée de coffre requise : l'appairage suffit.
- L'avis d'attente (`notifications/progress`) donne le code à l'agent, comme pour les secrets. Le résultat ne le répète pas : le code ne sert qu'avant la réponse.
- Aucune autorisation : chaque appel demande.
- Journal : `action = "external_action"`, `field` = le premier mot de l'action (programme, 32 caractères `[A-Za-z0-9._-]` au plus, sinon `?`), `destination = "sha256:<16 hex>"` de l'action complète, `decision`, `outcome`, `approved_on`. Le texte complet n'est pas écrit : il peut contenir un jeton. Ruling: empreinte et programme plutôt que le texte - le journal ne doit jamais porter un secret, et l'empreinte suffit à prouver quelle commande a été approuvée en la recalculant - coût si faux : relire la commande dans l'historique du shell.
- Serveur MCP de la CLI (`onepass mcp`, approbateur du terminal) : même outil, approbation dans le terminal.

## 5. Commandes

`onepass-mcp approve --action <texte> [--detail <libellé>=<valeur>]... [--reason <texte>] [--wait] [--timeout <s>] [--socket <path>]`

- Ouvre le socket de l'app (par défaut celui de l'installation, `<conteneur>/.onepass/mcp.sock`), envoie le `hello` du relais (le client est identifié comme d'habitude : premier ancêtre qui n'est pas un lanceur, par exemple `git` ou l'agent), fait `initialize` puis `tools/call request_approval`, affiche le code reçu sur la sortie d'erreur (« Approuve sur ton Mac ou ton iPhone, code kqmt »).
- `--wait` est accepté et vaut le comportement par défaut : la commande attend la réponse, au plus `--timeout` secondes (120 par défaut, 10 à 600).
- Codes de sortie : 0 approuvé ; 1 refusé ; 2 délai dépassé ou pas de réponse ; 3 agent non appairé, bail expiré ou refusé par les gardes ; 64 usage ; 69 app injoignable (socket absent, app verrouillée sans déverrouillage à distance).
- Aucun secret en argument : la commande ne lit rien du coffre.

`onepass approve ...` (CLI `onepass-cli`) : trouve le relais (`ONEPASS_MCP_RELAY`, sinon `/Applications/Cleon.app/Contents/Helpers/onepass-mcp`, sinon `~/Applications/...`) et le remplace par `exec` avec les mêmes arguments, pour que la chaîne des processus (et donc l'identité vue par l'app) reste celle de l'appelant.

## 6. Intégrations prêtes

Dans `scripts/agent-approval/`, documentées dans `docs/guides/agent-action-approval.md` :

- `git-pre-push` : hook `pre-push`. Lit les références poussées, demande l'approbation pour les branches protégées (`git config cleon.approve.branches`, `main master` par défaut, et tout tag si `cleon.approve.tags = true`), action « git push <remote> <branche> », détails dépôt et nombre de commits. Refus ou délai : la poussée s'arrête. Installation : copie ou `git config core.hooksPath`.
- `claude-pretooluse` (Python 3, `-I`, sans dépendance) : hook `PreToolUse` de Claude Code sur l'outil `Bash`. Lit l'appel en JSON, compare la commande à une liste d'expressions (fichier `~/.config/cleon/approve-patterns`, sinon les défauts : poussée vers `main` ou `master`, `git push --force`, `vercel --prod`, `az `, `kubectl apply|delete`, `terraform apply|destroy`, `supabase db push`, `prisma migrate deploy`, `alembic upgrade`, `rails db:migrate`, `stripe ` (sauf `stripe listen`), `npm publish`, `cargo publish`, `fly deploy`, `gcloud `, `aws `). Correspondance : `onepass approve`, accord = sortie 0 (la permission habituelle de Claude Code s'applique ensuite, rien n'est autorisé à sa place), refus = sortie 2 avec la raison sur la sortie d'erreur (Claude Code bloque l'appel et montre la raison). Pas de correspondance : sortie 0 sans rien demander.
- Les deux scripts échouent fermés : relais introuvable, app injoignable, sortie inconnue, tout bloque l'action, avec un message qui dit comment contourner à la main (`git push --no-verify`, retirer le hook).

Ruling: l'accord du téléphone ne remplace jamais la permission de Claude Code - le hook ne renvoie pas `permissionDecision: allow`, il laisse seulement passer - coût si faux : une question de plus dans Claude Code pour une commande déjà approuvée.

## 7. Interface

- Panneau du Mac : en-tête « Action hors du coffre », la commande en `CodeBox`, détails, code, boutons « Refuser » et « Autoriser une fois » (pas de durée).
- iPhone, écran de demande : même présentation, icône terminal, « Autoriser une fois » après Face ID, « Refuser ».
- Textes en quatre langues.

## 8. Modèle de menace, ajouts

| Attaquant | Capacité | Défense |
|---|---|---|
| A12. Agent qui maquille l'action | Fait approuver « git status » et lance « git push --force » | L'approbation couvre le texte exact : le hook passe la commande réelle ; l'agent ne peut pas changer la commande que Claude Code exécute après le hook. Un agent qui appelle lui-même `request_approval` avec un texte faux n'obtient qu'un « oui » sur ce texte, que rien d'autre n'utilise. |
| A13. Harcèlement d'approbations | Demandes en boucle | Limites de débit des invites, blocage après refus, bail (OP-27). |
| A5 (CloudKit hostile) | Rejoue une réponse | Réponse valable pour une seule demande en attente, signée par le téléphone. |

Risque résiduel : un hook est un fichier de l'utilisateur ; un agent qui peut écrire dans `.git/hooks` ou dans les réglages de Claude Code peut retirer la protection. Le guide le dit et propose `core.hooksPath` vers un dossier hors du dépôt.

## 9. Tests

- `onepass-core::remote` : `ExternalAction` aller-retour ; réponse `Grant5m` refusée pour ce type ; message avec un index de type inconnu refusé.
- `onepass-mcp` : `request_approval` approuvé, refusé, client non appairé, bail expiré, schéma (action vide, trop longue, trop de détails), aucune autorisation créée, ligne de journal (programme, empreinte, pas de texte).
- Relais : `approve` contre un faux serveur d'app (codes de sortie 0, 1, 2, 69, analyse des arguments).
- CLI : `onepass approve` trouve le relais par `ONEPASS_MCP_RELAY`.
- Scripts : tests shell et Python sur des entrées fictives avec un faux `onepass` (`ONEPASS_APPROVE_BIN`).
- Swift : `RemoteApprover` envoie `ExternalAction` pour une action externe, `RemoteResponder` ne propose pas de durée.
- Modèle formel : `agent_control.pv` couvre l'authenticité et l'injectivité de l'accord d'une action externe.
