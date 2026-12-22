# Pack des sites

Ce que l'app sait d'un site (propose-t-il la double authentification, les passkeys, et où sont ses réglages de sécurité) vient d'un pack construit à partir de jeux ouverts, mis à jour chaque semaine, et téléchargé en entier : jamais une requête par site. Interroger un service tiers site par site (`api.2fa.directory`, `passkeys-api.2fa.directory`) lui apprendrait quels sites la personne utilise ; OnePass ne le fait pas. Rien du coffre ne quitte l'appareil : la seule requête est le téléchargement du pack depuis la release GitHub de OnePass, au plus une fois tous les 7 jours.

## Sources et licences

| Source | Licence | Ce qui est pris |
| --- | --- | --- |
| [2FA Directory](https://github.com/2factorauth/twofactorauth) (`entries/*/*.json`) | MIT | `domain`, `additional-domains`, `tfa` (les méthodes), `documentation` |
| [2factorauth/passkeys](https://github.com/2factorauth/passkeys) (`entries/*/*.json`) | CC-BY-4.0 | `domain`, `additional-domains`, `passwordless` et `mfa`, `documentation` |
| `data/site-setup/<domaine>.json` (écrit à la main) | celle du dépôt (AGPL) | domaines liés, page de réglages et recette de mise en place, vérifiées par le fondateur |

Jamais embarqués : bitwarden/passkeys-index, passkeys.directory, les icônes de 2fa.directory. Mentions : [`NOTICE`](../NOTICE) et la ligne « Sources des données » de l'app. Le point CC-BY-4.0 dans une app de l'App Store est tranché plus bas (« CC-BY-4.0 dans l'App Store », OP-9).

## Format

`onepass-sites-<version>.json`, JSON compact, clés triées, 16 Mio et 100 000 sites au plus :

```json
{
  "format": 1,
  "version": 2026112001,
  "sites": {
    "github.com": {
      "twofa": ["custom-software", "sms", "totp", "u2f"],
      "passkey": "signin",
      "help": "https://docs.github.com/...",
      "additional_domains": [],
      "setup_totp": {
        "url": "https://github.com/settings/security",
        "verified": { "date": "2026-11-20", "browser": "chromium" },
        "steps": []
      }
    }
  }
}
```

- `twofa` : la liste `tfa` de 2FA Directory, triée, valeurs telles que l'amont les écrit.
- `passkey` : `"signin"` quand l'entrée passkeys a `passwordless: "allowed"`, sinon `"mfa"` quand elle a `mfa: "allowed"`, sinon absent.
- `help` : l'URL `documentation` de 2FA Directory (https, 2048 octets au plus), sinon celle de l'entrée passkeys, sinon absent.
- `additional_domains` : l'union des `additional-domains` des deux jeux et de la carte à la main.
- `setup_totp`, `setup_passkey` : seulement depuis `data/site-setup/<domaine>.json`. `steps` peut être vide (l'adresse de la page de réglages seule). `browser` vaut `chromium`, `firefox` ou `safari`.

Le manifeste `site-pack-manifest.json` donne la version, la date, le fichier du pack avec sa taille et son SHA-256, le nombre de sites et les commits amont (avec le SHA-256 de chaque archive). `site-pack-manifest.json.sig` est la signature hybride ML-DSA-87 + Ed25519 (base64, puis une fin de ligne) de ses octets exacts (voir « Clé de signature »).

## Règles des recettes

Appliquées à la construction, puis de nouveau au chargement dans l'app :

- vocabulaire fermé : `goto`, `click`, `wait_for`, `reauth`, `expect_qr`, `expect_passkey_prompt`, `done` ; toute autre étape ou clé est refusée ;
- `goto` : https seulement, sur le domaine du site ou l'un de ses domaines liés ; pas de saisie de texte, pas de script ;
- 12 étapes au plus, `timeout_s` de 1 à 60 ;
- un `click` dont le nom contient `delete`, `disable`, `remove`, `pay` (ou leurs formes françaises, espagnoles et italiennes) est refusé, comme un dernier clic « Verify » ou « Activate » ;
- une recette `setup_totp` finit par `expect_qr`, une recette `setup_passkey` par `expect_passkey_prompt`, et aucune ne contient l'`expect_*` de l'autre ;
- un bloc sans `verified` (`date`, `browser`) n'entre pas dans le pack et est listé dans `report.json`.

Le détail est dans [`data/site-setup/README.md`](../data/site-setup/README.md). Aucune recette ne s'exécute dans cette vague : le bandeau ne propose pas encore « Activer » ; `has_recipe` traverse le pont pour la suite.

## Construction

`scripts/site_pack.py build --twofa DIR --passkeys DIR --setup data/site-setup --sources FILE --version N --out DIR` lit les deux dépôts (données non fiables : chaque archive est dépaquetée dans son propre dossier vide, rien n'y est exécuté, Python tourne avec `-I`) et la carte à la main, puis écrit le pack, le manifeste et `report.json`. Une recette qui casse une règle fait échouer la construction et nomme le fichier. Autres commandes : `sign --manifest PATH` (clé dans `SITE_PACK_ED_PRIVATE_KEY`), `verify --manifest PATH --pack PATH --public-key B64`, `public-key`.

Tests : `python3 -I scripts/test_site_pack.py` (signature si OpenSSL 3 est là) et les suites de `core` et de VaultKit.

## Publication et mise à jour

`.github/workflows/site-pack.yml`, chaque lundi à 06:30 UTC dans le dépôt public (ou à la main, `publish: false` pour ne garder que les fichiers en artefacts) : tests, commits amont du jour (archive épinglée par commit et SHA-256), construction, signature avec `SITE_PACK_ED_PRIVATE_KEY`, vérification avec la variable `SITE_PACK_ED_PUBLIC_KEY`, attestation de provenance, puis envoi sur la release `site-pack` : le pack, puis la signature, puis le manifeste (`--clobber`). Les deux packs les plus récents restent. Cette release est une préversion jamais marquée *Latest* : la mise à jour de l'app Mac lit `releases/latest/download/appcast.xml` et ne doit jamais tomber sur elle.

Dans l'app, `SitePackStore` (VaultKit, `apple/VaultKit/Sources/VaultKit/Support/SitePack.swift`) prend le plus récent du pack livré et du dernier pack téléchargé. Au plus une fois par semaine, il lit le manifeste et sa signature depuis `https://github.com/soma-intelligence/onepass/releases/download/site-pack/`, vérifie la signature avec la clé publique compilée dans l'app (`SitePackStore.publicKey`), puis, si la version est plus grande, télécharge le pack, contrôle taille et SHA-256, vérifie chaque recette et le met en place par un renommage atomique. Une version égale ou plus ancienne, une signature fausse ou un pack qui ne correspond pas sont refusés ; le pack en place reste. La copie téléchargée est revérifiée à chaque chargement. Sans clé publique, aucune mise à jour : le pack livré reste seul. La copie livrée est de confiance comme le reste de l'app.

### Clé de signature

Le manifeste est signé par une clé hybride ML-DSA-87 + Ed25519 (`crypto::sign::HybridSigningKey`, la même construction que les signatures du coffre) sous le domaine `onepass/site-pack/manifest/v2`. Le fichier `.sig` est le base64 de `signature ML-DSA (4627 octets) || signature Ed25519 (64)`, puis un saut de ligne ; la clé publique épinglée dans l'app est `clé ML-DSA (2592 octets) || clé Ed25519 (32)` en base64. Les deux moitiés doivent se vérifier : casser Ed25519 seul (voir l'avis NSA de décembre 2026 et l'issue #47) ne suffit plus pour forger un pack.

La clé Ed25519 seule du 2026-12-04 (OP-9, `VcY/3aJaRwI68z4XiYTBeBDFRKc8hrlfro4uUABoLy4=`, secret `SITE_PACK_ED_PRIVATE_KEY`) est retirée : l'app ne l'accepte plus. Tant que la clé hybride n'existe pas, `SitePackStore.publicKey` est vide : l'app ne télécharge rien et garde le pack qu'elle embarque, et le workflow échoue à l'étape de signature.

Le signataire est le code du noyau (`core/onepass-core/examples/pack_sign.rs`), pas Python : la CI signe et vérifie avec le code même que l'app exécute. La graine existe à un seul endroit : le secret `SITE_PACK_SIGNING_KEY` de l'environnement `site-pack`, limité à la branche `main`. Un secret GitHub ne se relit pas : s'il est perdu ou s'il fuit, on fait une rotation (procédure ci-dessous, puis une version de l'app). Rien ne casse en attendant : une signature fausse laisse le pack en place.

Une clé à part, jamais la clé Sparkle, celle du pack d'icônes ou celle du pack de courtiers : une fuite de l'une ne doit rien donner sur les autres. Procédure de création ou de rotation, par le fondateur, jamais par un agent :

1. `cd core && cargo run --release -q -p onepass-core --example pack_sign -- keygen | gh secret set SITE_PACK_SIGNING_KEY --env site-pack` : la clé privée (64 octets, base64) passe par l'entrée standard sans être écrite ni affichée ; la clé publique s'affiche sur la sortie d'erreur.
2. `gh variable set SITE_PACK_PUBLIC_KEY --env site-pack --body '<clé publique>'`.
3. Écrire la clé publique dans `SitePackStore.publicKey` et livrer une version de l'app.
4. Supprimer l'ancien secret `SITE_PACK_ED_PRIVATE_KEY` et la variable `SITE_PACK_ED_PUBLIC_KEY`.

### CC-BY-4.0 dans l'App Store

Ruling: the passkeys data (CC-BY-4.0) ships in App Store builds, with attribution in the app - CC BY 4.0 allows commercial use and redistribution of adapted material on attribution (section 3(a)), section 3(a)(2) accepts a link to a resource holding the attribution, and the data reaches every user unencumbered: the pack is a plain JSON resource (FairPlay encrypts the executable, not resources), published as is on the `site-pack` release, under the same licence - cost if wrong: rebuild the pack without the passkeys source (`passkey` field absent, the app shows less), with no data or setting lost.

Ce que l'app montre (Réglages, À propos) : la ligne « Données des sites » nomme les deux jeux, leurs licences, l'auteur (2factorauth et ses contributeurs) et dit que les données sont adaptées ; la ligne « Licences et mentions » ouvre [`NOTICE`](../NOTICE), qui donne le lien vers la licence, le dépôt d'origine et ce qui a été changé. Aucune condition en plus n'est posée sur ces données : la licence AGPL du dépôt ne les couvre pas, `NOTICE` le dit par jeu. Si un avocat demande plus, le plus prudent est de retirer la source passkeys du workflow (une ligne de `site-pack.yml`) avant de toucher à l'app.

## Pack livré dans l'app

`apple/SitePack/onepass-sites.json` est le pack de base, copié dans l'app à une version de l'app, jamais chaque semaine : les packs hebdomadaires arrivent par la mise à jour signée ci-dessus. Pour le remplacer : construire, vérifier le SHA-256 contre le manifeste, copier le fichier.

## Liste du fondateur pour `data/site-setup`

Les cartes de `data/site-setup` sont la seule entrée écrite à la main du pack. Pour chaque site :

1. Vérifier le domaine, ses domaines liés et la page de réglages de sécurité (URL https exacte).
2. Dérouler la recette soi-même, sur son propre compte connecté, dans le navigateur noté, jusqu'au QR code (TOTP) ou à l'invite de passkey, sans jamais valider ni activer.
3. Seulement alors, écrire `verified` (`date` du jour, `browser` : `chromium`, `firefox` ou `safari`). Personne d'autre, aucun script ne le pose.
4. Lancer `python3 -I scripts/site_pack.py build ...` en local : la construction nomme le fichier et la règle en cas d'erreur, et `report.json` liste ce qui reste hors du pack.
5. Revoir la recette à chaque changement visible du site : un bloc périmé se retire (ou perd `verified`).
