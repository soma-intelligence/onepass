# Extension Cléon

Extension WebExtension (Manifest V3, TypeScript, sans framework, bundle `esbuild`) pour Chromium, Firefox et Safari. Elle parle à l'app (ici, l'hôte natif de développement `onepass-native-host`) par le protocole du pont décrit dans la spec du jalon 4 (`docs/superpowers/specs/2026-10-25-milestone-4-extension-design.md`) et dans la section "Extension navigateur" de [`docs/security/README.md`](../docs/security/README.md).

Aucune crypto de coffre dans l'extension : elle ne reçoit que ce qu'il faut pour l'action en cours, pour une origine précise, après un geste de l'utilisateur.

## Prérequis

- Node 22 (`npm ci` depuis `extension/`, `package-lock.json` commité, versions exactes).
- Rust via `rustup` (toolchain fixée par `core/rust-toolchain.toml`) pour construire l'hôte natif.
- Pour les tests de bout en bout : `openssl` (certificat auto-signé de test) et Chromium de Playwright (`npx playwright install chromium`).

## Construire

```sh
cd extension
npm ci
npm run build              # dist/chromium, dist/firefox, dist/safari
npm run build:chromium     # un seul navigateur
node build.mjs firefox     # idem pour Firefox ou Safari
node build.mjs --dev       # ajoute des source maps en ligne (absentes par défaut)
node build.mjs --dev-host  # Chrome et Firefox parlent à l'hôte de développement
```

Chrome et Firefox parlent par défaut à l'hôte `me.somalabs.onepass`, le relais de l'app Mac (section "App Mac"). `--dev-host` construit pour l'hôte de développement `me.somalabs.onepass.dev` ; les tests de bout en bout et le labo le passent. Un build ne parle qu'à un seul hôte, sans repli.

Classifieur de champs : par défaut l'heuristique (`ONEPASS_CLASSIFIER=heuristic`), sans modèle ni code `onnxruntime-web`, et avec la CSP habituelle. Un build avec modèle prend `ONEPASS_CLASSIFIER=gbm` (modèle A) ou `encoder` (modèle B) et `ONEPASS_MODEL_DIR`, le dossier qui contient `gbm.onnx`, ou `encoder.onnx` et `tokenizer.json` (sortie de `ml/`, jamais commitée) :

```sh
ONEPASS_CLASSIFIER=gbm ONEPASS_MODEL_DIR=../ml/out/bench-model node build.mjs chromium
```

Le build copie alors le modèle dans `model/` et le fichier WASM d'`onnxruntime-web` dans `ort/`, et ajoute `'wasm-unsafe-eval'` à la CSP des pages de l'extension. L'inférence tourne dans le service worker ; le content script n'envoie que les traits des champs, jamais leur valeur. Un modèle dont `feature_version`, `vectorizer_version`, la liste des étiquettes ou (pour `gbm`) `vector_dim` ne correspondent pas à ce build est refusé, et l'heuristique reste en place. Les règles de sécurité passent après le modèle : un champ invisible reste `unknown`, le modèle n'est jamais consulté dans le cadre d'un autre site (où tout remplissage est refusé de toute façon), et il ne lève jamais un refus. `npm run e2e` avec ces variables lance aussi `e2e/classifier.spec.ts` (chargement du modèle dans Chromium, temps par formulaire).

## Identifiant de l'extension

Le manifeste Chromium n'a pas de champ `key` : l'identifiant est calculé par Chrome à partir du chemin du dossier chargé (`dist/chromium`). Il change donc d'une machine à l'autre ; le manifeste de l'hôte natif doit lister l'identifiant effectivement obtenu. Firefox utilise `onepass@somalabs.me`.

## Charger l'extension non empaquetée

Construire d'abord (`npm run build`).

**Chrome et Chromium.** Ouvrir `chrome://extensions`, activer le mode développeur, "Charger l'extension non empaquetée", choisir `extension/dist/chromium`. Noter l'identifiant affiché : il sert au manifeste de l'hôte (voir plus bas).

**Firefox.** Ouvrir `about:debugging#/runtime/this-firefox`, "Charger un module complémentaire temporaire", choisir `extension/dist/firefox/manifest.json`. Le module est retiré à la fermeture de Firefox. Son identifiant est fixe : `onepass@somalabs.me`.

Firefox MV3 n'accorde pas les permissions d'hôte à l'installation : elles sont optionnelles. Sans elles, le script de contenu ne s'injecte nulle part et aucune icône n'apparaît. Les accorder dans `about:addons` > Cléon > Permissions : activer l'accès aux données de `https://*/*` (tous les sites en HTTPS). Le manifeste ne demande que `https://*/*`, jamais HTTP.

**Safari (Mac).** L'extension est empaquetée dans l'app Mac : cible `OnePassSafari` (`apple/SafariExtension/`, identifiant `me.somalabs.onepass.safari`), intégrée à `OnePass.app/Contents/PlugIns`, dont les ressources sont `dist/safari` (une phase de build les copie ; construire l'extension avant l'app). Safari n'a pas d'hôte de messagerie native : `src/background/safari.ts` envoie chaque trame par `browser.runtime.sendNativeMessage` au `SafariWebExtensionHandler` de l'extension d'app, qui la relaie octet pour octet (même enveloppe, même appairage, même session que Chrome, R-03). `native.ts` choisit ce transport quand les pages de l'extension sont servies depuis `safari-web-extension:`.

Dans un build signé par l'équipe (Release-CloudKit, Release-Signed), l'extension d'app joint l'app par son socket `bridge.sock` dans le conteneur App Group (section "App Mac"). Le build Debug embarque en plus l'hôte de développement (`Contents/MacOS/onepass-native-host`, signé avec le bac à sable hérité) et le préfère, en le lançant une fois par connexion, comme Chrome. Sans l'un ni l'autre (Release signé ad hoc), l'extension affiche "App Cléon introuvable". L'extension d'app est dans le bac à sable : l'hôte lit `~/.onepass-dev/native-host.json` où `~` est `~/Library/Containers/me.somalabs.onepass.safari/Data`, avec `"allowed_extensions": ["me.somalabs.onepass.safari"]`. Le fichier de fixture et le `data_dir` doivent être dans ce conteneur (le bac à sable ne lit pas le dépôt). Approbation `file` : `onepass-native-host approve <code> --config ~/Library/Containers/me.somalabs.onepass.safari/Data/.onepass-dev/native-host.json`.

Essayer : `cd extension && npm run build`, puis `make -C apple project` si besoin et un build Debug de `Cléon` pour macOS, lancer l'app une fois (Safari découvre l'extension), activer Safari > Réglages > Avancés > "Afficher les fonctionnalités pour les développeurs web", puis Développement > "Autoriser les extensions non signées" (build signé ad hoc), et cocher Cléon dans Safari > Réglages > Extensions. Safari sur iPhone et iPad attend le pont dans l'app (pas de processus fils sur iOS).

## App Mac (production)

Spec : `docs/superpowers/specs/2026-10-27-release-bridge-design.md`. L'app Cléon sert le pont depuis le coffre déverrouillé, sur `bridge.sock` dans son conteneur App Group ; elle vérifie la signature de chaque client (extension Safari, relais) et chaque client vérifie la sienne. Chrome et Firefox lancent `OnePass.app/Contents/Helpers/onepass-relay` (builds signés par l'équipe seulement). L'app écrit elle-même les manifestes de messagerie native au lancement et à chaque retour au premier plan, pour chaque navigateur installé déjà lancé une fois (spec `docs/superpowers/specs/2026-11-02-browser-auto-pairing-design.md`). Installer l'app et l'extension suffit : Safari et un navigateur signé connu (Chrome, Edge, Brave, Firefox) s'associent sans code, et le popup affiche "Connectée à Cléon". Un autre navigateur, ou une extension oubliée dans l'app, passe par le code et Touch ID. Le script ci-dessous reste un secours de développement :

```sh
node scripts/install-app-host.mjs --app /Applications/OnePass.app --browser chrome --extension-id <identifiant>
node scripts/install-app-host.mjs --app /Applications/OnePass.app --browser firefox
```

L'app ne sert que les identifiants de son réglage `ONEPASS_BROWSER_EXTENSIONS` (`apple/project.yml`, Firefox par défaut) : y ajouter l'identifiant Chrome, puis reconstruire. App fermée : "App Cléon introuvable" ; app verrouillée : "Cléon est verrouillé", le bouton met l'app au premier plan. L'appairage par code s'approuve dans l'app avec Touch ID ; Réglages > Remplissage automatique > Navigateurs liste les appairages (navigateur vérifié, "Associée automatiquement"), les oublie (ce qui bloque l'association automatique de cette extension) et propose "Autoriser de nouveau".

Test de bout en bout optionnel (relais signé, sonde signée à la place de l'app) : `test/bridge/app-relay.test.ts`, mode d'emploi en tête du fichier et dans `core/onepass-ffi/examples/bridge_probe.rs`.

## Hôte natif de développement

`node scripts/install-dev-host.mjs --browser chrome|chromium|firefox|all [--profile <dossier>] [--extension-id <id>] [--host <binaire>] [--config <fichier>]` écrit le manifeste `me.somalabs.onepass.dev.json` et un script d'enveloppe `onepass-native-host.sh` (à côté de la configuration, `~/.onepass-dev/native-host.json` par défaut) qui lance `core/target/debug/onepass-native-host --config <fichier>`. Sans `--profile`, les manifestes vont dans les dossiers utilisateur de Chrome, Chromium et Firefox ; avec `--profile <dossier>`, dans `<dossier>/NativeMessagingHosts/` (famille Chromium seulement). Pour Chrome et Chromium, l'identifiant vient de `--extension-id`, sinon de `allowed_extensions` dans la configuration.

### Configuration de l'hôte

Le fichier JSON est lu par `onepass-native-host` (`--config <fichier>`, sinon `ONEPASS_NATIVE_HOST_CONFIG`, sinon `~/.onepass-dev/native-host.json`). Champs inconnus refusés.

| Champ | Sens |
| --- | --- |
| `data_dir` | dossier de données de l'hôte (`~` accepté) |
| `allowed_extensions` | identifiants d'extension autorisés : identifiant Chrome nu (sans `chrome-extension://`) et `onepass@somalabs.me` pour Firefox |
| `source` | `{"kind":"fixture","path":...}` ou `{"kind":"dev"}` (voir ci-dessous) |
| `approval` | `auto` (build debug uniquement, refusé par un binaire release) ou `file` |
| `unlocked` | coffre déverrouillé au démarrage, `true` par défaut |
| `unlock` | réponse à la requête `unlock` d'un coffre verrouillé : `instant` (défaut, le coffre s'ouvre tout de suite) ou `file` (déverrouillage différé, voir ci-dessous) |
| `reprompt` | `deny` (défaut) ou `allow` : réponse aux items qui demandent une nouvelle authentification |

Déverrouillage différé (`"unlock": "file"`, avec `"unlocked": false`) : l'hôte se comporte comme l'app pendant que Touch ID est affiché. À la requête `unlock`, il écrit `<data_dir>/unlock-pending`, répond qu'il est encore verrouillé et le reste. Il s'ouvre quand `<data_dir>/unlock-approved` existe (vérifié avant chaque requête suivante), puis retire les deux fichiers ; une approbation sans demande n'ouvre rien. Pour approuver à la main : `touch <data_dir>/unlock-approved` après avoir fait le geste dans le navigateur. C'est le mode qui exerce l'attente puis la reprise de l'extension (menu, carte, chaîne) ; le laboratoire l'utilise pour ses départs verrouillés, avec un délai d'approbation réglable (`LAB_UNLOCK_DELAY_MS`, 800 ms par défaut). L'hôte répond aussi `{"ok":true}` au message simple `open_app` (il n'a pas d'app à mettre au premier plan), comme `onepass-relay` en production.

Source `fixture` : items fictifs d'un fichier JSON (par exemple `core/onepass-native-host/fixtures/e2e.json`, Alex Martin et `atlas-cloud.test`), chargés dans un vrai coffre chiffré en mémoire. Build debug uniquement : un binaire release la refuse.

```json
{
  "data_dir": "~/.onepass-dev/native-host",
  "allowed_extensions": ["<identifiant Chrome>", "onepass@somalabs.me"],
  "source": { "kind": "fixture", "path": "/chemin/vers/onepass/core/onepass-native-host/fixtures/e2e.json" },
  "approval": "file"
}
```

Source `dev` : le dossier de la CLI de développement (`path` optionnel, défaut `data_dir`).

```json
{
  "data_dir": "~/.onepass-dev",
  "allowed_extensions": ["<identifiant Chrome>", "onepass@somalabs.me"],
  "source": { "kind": "dev" },
  "approval": "file"
}
```

Le coffre `dev` se déverrouille comme la CLI : `ONEPASS_PASSWORD` avec `ONEPASS_DEV_ALLOW_ENV_PASSWORD=1`.

### Installer l'hôte

```sh
cd core && cargo build -p onepass-native-host      # core/target/debug/onepass-native-host
cd ../extension
node scripts/install-dev-host.mjs --browser chrome --extension-id <identifiant> --config <fichier>
node scripts/install-dev-host.mjs --browser firefox --config <fichier>
```

Sans `--profile`, les manifestes vont dans les dossiers utilisateur du navigateur. Même contrainte pour l'installateur : si le dépôt est sous `~/Desktop`, `~/Documents` ou `~/Downloads`, le navigateur ne pourra pas lancer `core/target/debug/onepass-native-host`; passer une copie du binaire située ailleurs avec `--host <binaire>`. Pour essayer sans toucher à un profil réel : `--browser chromium --profile <dossier-temporaire>` écrit `<dossier>/NativeMessagingHosts/me.somalabs.onepass.dev.json` (famille Chromium seulement ; `--profile` avec Firefox est refusé).

## Appairage

1. Cliquer l'icône de l'extension : "Appairer avec Cléon". L'extension affiche un code à 6 chiffres (`123 456`).
2. Côté hôte :
   - `approval: "auto"` : approbation immédiate sans comparaison (tests, build debug uniquement : un binaire release refuse de démarrer avec ce réglage), le code est écrit dans `<data_dir>/native-host.log` ;
   - `approval: "file"` : l'hôte écrit `<data_dir>/pending-pairing.json` (code, nom, navigateur). Comparer le code avec celui de l'extension, puis le valider avec `core/target/debug/onepass-native-host approve 123456 --config <fichier>` (écrit `<data_dir>/pairing-approved`).
3. Si les deux codes sont identiques, cliquer "Les codes sont identiques" dans l'extension. Si les codes diffèrent, refuser : quelqu'un s'est glissé sur le canal.

Le délai est de 120 s. L'appairage est enregistré des deux côtés seulement après les deux confirmations (spec 6.4). "Oublier cet appairage" dans l'extension, ou la suppression de l'entrée de `pairings.json` côté hôte, le révoque.

## Tests de bout en bout

`npm run e2e` (Playwright, `e2e/playwright.config.ts`) :

- construit `dist/chromium` et `dist/chromium-e2e` (`node build.mjs chromium --e2e` : même extension, plus une poignée vers le routeur et la session du service worker, utilisée seulement par `e2e/security.spec.ts` ; le build normal ne la contient pas), puis l'hôte natif (`cargo build -p onepass-native-host`) ;
- génère un certificat auto-signé avec `openssl` (requis) pour les hôtes de test, que Chromium accepte par `--ignore-certificate-errors-spki-list` (empreinte de sa clé seulement) ;
- démarre un serveur local (`e2e/server.ts`) qui sert HTTPS et HTTP sur un seul port ; `--host-resolver-rules="MAP * 127.0.0.1:<port>, EXCLUDE localhost"` y envoie tous les noms (`atlas-cloud.test`, `accounts.google.com`, `evil.test`…), et `context.route` coupe toute autre requête. Aucune requête ne sort de la machine ; aucun site tiers réel n'est contacté ;
- lance Chromium sans interface (`channel: "chromium"`, nouveau mode headless, qui charge les extensions) avec un profil neuf par test, et l'hôte natif réel en mode `fixture` (`core/onepass-native-host/fixtures/e2e.json`, approbation `auto`).

Découverte de l'hôte natif : Chromium lit le manifeste dans `<user-data-dir>/NativeMessagingHosts/` du profil lancé par Playwright ; rien n'est écrit dans les dossiers de l'utilisateur. Le manifeste est lu au moment de `connectNative` : le harnais lit l'identifiant de l'extension dans l'URL du service worker, puis écrit le manifeste et la configuration de l'hôte avant le premier appairage, sans relancer le navigateur.

Le coffre chiffré de la fixture est construit une fois par lancement (environ 10 s en debug) puis copié pour chaque test. Premier lancement : `npx playwright install chromium`.

## Lancer les tests

```sh
cd extension
npm run check    # typecheck, vitest, build des trois navigateurs
npm run e2e      # Playwright, Chromium, hôte natif réel
cd ../core
cargo test -p onepass-bridge -p onepass-native-host
cargo test -p onepass-bridge --features vectors --test vectors   # vecteurs croisés Rust/TypeScript à jour
```

`npm run e2e` demande `cargo` (il construit l'hôte avec `cargo build --locked -p onepass-native-host` au démarrage), `openssl`, et Chromium de Playwright : `npx playwright install chromium` une fois. Le harnais lance l'hôte depuis une copie temporaire, car macOS interdit à Chromium sans interface de lancer un binaire situé sous `~/Desktop`, `~/Documents` ou `~/Downloads`. Rien n'est écrit dans les profils de l'utilisateur et aucune requête ne sort de la machine.

## Harnais visuel

`npm run build:chromium && node scripts/ui-shots.mjs <dossier-de-sortie> [--only nom,nom]` rend les pages de l'extension (popup, menu, overlay, proposition d'enregistrement) hors extension, avec des réponses fictives, en clair et en sombre, et enregistre une capture par état. Outil de développement, rien n'est embarqué dans l'extension.

## Langue et apparence

L'interface suit la langue du navigateur (`chrome.i18n.getUILanguage()`) : français (tutoiement) si elle commence par `fr`, anglais sinon, français sans runtime (tests unitaires). Les textes sont écrits en paires `tr("…", "…")` (`src/shared/i18n.ts`) ; la description du manifeste vient de `_locales/fr` et `_locales/en` (`default_locale: fr`). Les tests de bout en bout et le laboratoire lancent Chromium avec `--lang=fr-FR`.

Apparence alignée sur l'app Mac : sombre d'abord avec un mode clair, surfaces translucides (flou, filets de 1 px, coins de 12 à 14 px), accent indigo `#5856D6`, cartes de lignes avec étiquettes en minuscules teintées d'accent, icônes de catégorie illustrées (`src/ui/art.ts`, dessins originaux), toasts avec coche verte ou triangle rouge. L'app n'envoie pas d'icône de site par le pont : pas de favicon, et aucun service d'icônes tiers.

Captures sur la vraie extension et le vrai hôte (hors suite) : `ONEPASS_E2E_SHOTS=<dossier> npx playwright test -c e2e/playwright.config.ts shots`. Le harnais visuel accepte `--lang en`.

## Laboratoire d'autofill

`lab/` contient un laboratoire qui génère des sites fictifs à partir d'une graine et mesure ce que l'extension remplit, et ce qu'elle ne doit jamais remplir (fuites vers un autre hôte ou un champ piège). Commandes (`npm run lab:smoke`, `npm run lab`, `npm run lab:repro`, `npm run lab:corpus`), garde-fous du corpus et limites : voir [`lab/README.md`](lab/README.md).

## Ordre des comptes

Quand un site a plusieurs logins, l'app les classe ; l'extension garde cet ordre dans le menu, la pastille et la popup (spec `docs/superpowers/specs/2026-12-21-account-environment-and-polish-design.md`). Elle fournit deux indices, qui ne changent que l'ordre :

- le compte de la page (`src/content/context.ts` `findAccount`, `src/content/shown-account.ts`) : l'identifiant tapé, sinon, sur une étape de mot de passe, l'adresse que le formulaire garde, qu'un repère connu porte, que l'URL donne (`login_hint`...) ou que la page affiche près du champ. Deux adresses différentes : aucun indice. L'adresse et le domaine annoncé (`hd`) ne quittent la page que hachés avec le sel de la session ;
- "Coffre en premier dans ce profil" (popup, dès deux coffres) : l'identifiant du coffre reste dans `storage.local` de ce profil du navigateur (`preferred_vault`) et part dans `client_info`.

Les champs nouveaux ne partent que vers une app qui annonce `account_hints` dans `status` (`session.ts` `supports`) : une app plus ancienne refuse un champ inconnu. Tests de bout en bout : `e2e/account.spec.ts`.

## Configurer la double authentification par QR code

Dans la popup, la partie du site courant propose "Scanner le QR code 2FA" (spec `docs/superpowers/specs/2026-11-13-two-factor-passkey-setup-design.md`, section 1). L'extension cherche le QR de configuration dans la page (images, canvas, SVG, fonds CSS et liens `otpauth://` du document et des cadres de même origine), puis, si rien n'est décodé, fait une capture de l'onglet visible. Sans résultat, la carte propose de coller la clé de configuration. Le décodage est local (jsQR, chargé à la demande) et la recherche n'envoie aucune requête. La carte de confirmation montre l'émetteur et le compte lus dans le QR, choisit le login cible et enregistre le secret sur ce login par l'hôte natif. Une fois l'écriture confirmée par l'app, le code est rempli dans le champ du site.

Limites :

- `activeTab` seulement : la capture ne marche qu'après un clic sur le bouton de l'extension dans la barre d'outils, qui ouvre la popup. Une page ne peut jamais lancer un scan.
- Seul `otpauth://totp/` est accepté. `otpauth-migration://` et HOTP sont refusés.
- Un login qui a déjà un autre code demande "Remplacer ?", Annuler par défaut ; en cas de remplacement l'ancien code reste sur le login.
- Les codes de récupération détectés dans la page sont proposés, jamais enregistrés sans clic.
- Le code est rempli, jamais soumis : c'est l'utilisateur qui appuie sur le bouton du site.
- Le secret ne passe que par la mémoire de l'extension et le pont chiffré. Il n'est écrit dans aucun stockage, aucun journal, et n'est jamais renvoyé à la page.

Permissions : aucune nouvelle. La fonction utilise `activeTab` et `scripting`, déjà présents dans `manifests/base.json`. `<all_urls>` n'est pas demandé (décision du 2026-11-13).

État : Chromium vert en tests unitaires et de bout en bout (`e2e/setup-qr.spec.ts`), avec la capture remplacée par un bouchon, car Chromium sans interface n'accorde pas `activeTab`. Firefox : non exercé. Safari et les vrais sites : non exercés.

Passe automatique du 2026-12-04 (OP-10) : tests unitaires de la configuration 2FA (`test/setup`, otpauth et décodeur QR) verts, manifeste vert, build des trois cibles vert, relais Safari `swift test --package-path apple/SafariExtension/SafariRelay` 39/39 vert. Non joués : `e2e/setup-qr.spec.ts` (13 tests) et les tests du labo qui ouvrent Chromium, car le Chromium que demande Playwright 1.59.1 (`chromium-1217`) n'est pas installé sur la machine (`npx playwright install chromium` à lancer une fois) ; la sonde Safari (`apple/scripts/safari-probe`, `test/bridge/app-safari.test.ts`), qui doit être signée avec l'identité de l'équipe et joindre une app Cléon signée ouverte. Restent donc à la main les sept points ci-dessous, plus la sonde Safari : construire et signer la sonde comme l'indique l'en-tête de `main.swift`, ouvrir l'app, lancer `test/bridge/app-safari.test.ts`.

Vérification à la main (à faire par le propriétaire, avec l'hôte de développement et le coffre de la fixture, sur les pages `/2fa/*` que sert `e2e/server.ts` pour `https://atlas-cloud.test`, avec le certificat et les règles de résolution du harnais, voir "Tests de bout en bout") :

1. Chrome, `dist/chromium` : page `/2fa/frame` (QR dans un cadre d'une autre origine), clic sur le bouton de l'extension dans la barre d'outils, puis "Scanner le QR code 2FA". Attendu : la capture lit le QR et la carte s'ouvre. C'est le seul test de la vraie capture `activeTab`.
2. Firefox, `npm run build` puis `about:debugging#/runtime/this-firefox`, "Charger un module complémentaire temporaire", `dist/firefox/manifest.json`. Vérifier d'abord dans `about:addons` que les permissions d'hôte sont accordées (Firefox MV3 les rend facultatives).
3. Firefox, page `/2fa/img` : le QR est lu dans la page, la carte propose le login Atlas, "Ajouter" enregistre, le code est rempli sans soumission.
4. Firefox, page `/2fa/frame` : même chose par la capture, après un clic sur le bouton de la barre d'outils.
5. Firefox, remplacement : refaire l'étape 3 sur un login qui a déjà un autre code. Attendu : "Remplacer ?", Annuler par défaut, et après "Remplacer" l'ancien code apparaît comme "Ancien code" sur le login.
6. Firefox, page `/2fa/manual` (clé en texte, pas de QR) : la carte propose de coller la clé, le collage enregistre.
7. Firefox, page `/2fa/codes` : après l'enregistrement, la carte propose les codes de récupération ; rien n'est écrit sans clic sur "Enregistrer".

## Limites et reports

Rulings de la spec (section 14) qui bornent cette version :

- R-08 : Chromium et Firefox sont exercés, les tests de bout en bout ne tournent que sur Chromium (Playwright ne charge d'extensions que là). Safari est empaqueté pour le Mac (voir plus haut) ; son relais a des tests unitaires (`swift test --package-path apple/SafariExtension/SafariRelay`) mais pas de test de bout en bout.
- R-10 : aucune exception aux iframes d'autres sites, même pour un paiement (Stripe et consorts). Les cartes dans ces iframes ne sont pas remplies.
- R-11 : la chaîne "Connexion en un clic" s'arrête (`handoff`) dès que le domaine sort de la liste autorisée, sans exception, même pour un SSO d'entreprise à domaines multiples.
- R-12 : "Se souvenir de cet appareil" n'est jamais touché. La soumission automatique est une préférence locale par item (`chrome.storage.local`, activée par défaut) ; il n'y a pas encore d'interface pour la changer (pas d'UI `autoSubmit`).
- R-13 : pas d'apprentissage des étapes inconnues ; une étape inconnue rend la main.
- R-15 : mode autonome Windows et Linux (core en WASM, CloudKit JS, WebAuthn PRF) reporté.
- R-16 : passkeys reportées au jalon 3.
- R-17 : vérification de la signature de code du navigateur appelant et relais XPC vers l'app au jalon 2. Un logiciel qui lit le profil du navigateur obtient la clé d'appairage et peut demander des secrets pour des origines précises (voir la section "Extension navigateur" de `docs/security/README.md`).

Origines : HTTPS seulement, aucune exception de développement (R-18).

## Hygiène mémoire

- L'historique du générateur (20 entrées) vit dans un tableau en mémoire du service worker. Il n'est écrit dans aucun stockage (`storage.session` compris), il est vidé au verrouillage et quand l'appairage est oublié, et un redémarrage du worker le repart vide. L'ancienne clé `genHistory` de `storage.session` est supprimée au démarrage.
- Le mot de passe de la proposition d'enregistrement est effacé dès l'enregistrement, le refus ou la fermeture, et au plus tard après 2 minutes.
- Les `Uint8Array` de clés et de secrets (appairage, KEM, session, canal natif) sont effacés par `wipe` dans des blocs `finally`, y compris sur les chemins d'erreur.
- Limite assumée : les chaînes JavaScript sont immuables et ne peuvent pas être effacées. Un mot de passe affiché, copié, rempli ou décodé depuis un message reste en mémoire jusqu'au ramasse-miettes, hors de notre contrôle.

## Avertissements de développement

- L'hôte de développement affiche `DEV MODE` dans son journal et n'est pas fait pour de vrais secrets. N'y mettre aucun vrai identifiant, mot de passe, carte ou coffre personnel.
- Son dossier de données (`data_dir`) contient : `pairings.json` (clé d'appairage en clair, 0600), `native-host.log` et `audit.log` (opérations sans valeurs), `fixture-cache.bin` (coffre de la fixture, clés de test comprises) et, en mode `file`, `pending-pairing.json` / `pairing-approved`.
- Le cache de la fixture persiste tout login enregistré via l'extension (proposition d'enregistrement, "Enregistrer un nouveau login"), d'une session à l'autre. Supprimer `fixture-cache.bin` pour repartir de zéro.
- Ne jamais utiliser de vrais secrets avec la fixture ni avec la source `dev` hors de la machine de développement.
