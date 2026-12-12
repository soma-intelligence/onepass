# Essai : remplir le navigateur intégré de Claude par Accessibilité (OP-32, tâche 1)

Date : 2026-12-01
Spec : `docs/superpowers/specs/2026-12-01-agent-fill-missions-design.md`, section 5.
Verdict : **l'approche 1 tient.** Lecture de l'URL, repérage des champs, écriture, événements et appui sur le bouton marchent par Accessibilité seule.

## Montage

- App Claude pour Mac lancée par MultiClaude (deux instances, PID 58563 et 1513). La session de l'essai tournait dans 58563.
- Outils jetables en Swift (`AXUIElementCreateApplication`, parcours de `AXChildren`), lancés depuis le terminal de la session. `AXIsProcessTrusted()` = vrai.
- Page de test locale : formulaire `u` (texte), `p` (`type=password`), bouton « Sign in », compteur d'événements. Valeurs de test factices.
- `AXManualAccessibility` et `AXEnhancedUserInterface` mis à vrai sur l'app avant le parcours (Electron).

## Observé

| Point | Résultat |
|---|---|
| Zone web du navigateur intégré | `AXWebArea`, titre = titre de la page |
| `AXURL` sur une vraie page | URL réelle en HTTPS (vu sur App Store Connect dans le navigateur intégré d'une autre session, en lecture seule) |
| `AXURL` sur la page de test | `data:text/html;...` : le navigateur intégré sert les fichiers locaux en `data:` |
| Champs | `AXTextField` avec `AXDOMIdentifier` (`u`, `p`), `AXValue` modifiable |
| Écriture `AXUIElementSetAttributeValue(kAXValueAttribute)` | succès, valeurs dans la page (10 et 14 caractères) |
| Événements reçus par la page | `input` puis `change` sur chaque champ, `isTrusted: true` ; pas de `keydown` ni `beforeinput` |
| `AXPress` sur le bouton | formulaire soumis (`submitted 10/14`) |
| Relecture de `AXValue` après écriture | longueur 0 pour les deux champs, alors que la page a les valeurs |

## Points qui changent le plan

1. **Le champ mot de passe est un `AXTextField`, pas un `AXSecureTextField`.** Le classifieur de `FillKit` ne peut pas se fier au rôle dans ce navigateur. Il doit lire `AXDOMInputType` (ou équivalent), puis `autocomplete`, puis le libellé. À vérifier en tâche suivante quel attribut porte `type=password`.
2. **La relecture de `AXValue` rend vide.** Le helper ne peut pas confirmer l'écriture par Accessibilité. `filled` doit être rendu sur la foi du code de retour du setter. Pas de contrôle par relecture.
3. **L'arbre est lisible même quand le navigateur est masqué** et la session absente de la fenêtre (l'onglet de test a été trouvé alors que l'app disait la session hors de toute fenêtre). La règle de la spec qui part de l'élément qui a le focus est donc indispensable : sans elle, on remplirait un onglet invisible. Ajouter un test : zone web sans focus = `tab_mismatch`.
4. **Pages locales en `data:`.** Le test de bout en bout doit utiliser une page servie en HTTPS (serveur local de test), pas un fichier.
5. **Identité de l'app.** `osascript 'id of app "Claude"'` rend `com.anthropic.claudefordesktop.helper` ; l'app au premier plan est `com.anthropic.claudefordesktop`, et les instances MultiClaude tournent depuis `~/Library/Application Support/MultiClaude/Runtimes.noindex/`. La liste autorisée doit vérifier l'équipe de signature d'Anthropic sur le PID, pas un chemin ni un nom.

## Non couvert

- Une vraie page de connexion en HTTPS avec un framework (React) qui écoute ses propres événements.
- Le cas focus : l'essai a écrit sans focus sur le champ. Le flux réel part du focus.
- Le helper signé et en bac à sable léger : l'essai tournait comme processus non signé du terminal.

Outils et page supprimés après l'essai.
