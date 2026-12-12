# Cléon Business : facturation Stripe

Date : 2026-12-04. Carte : OP-34, étape 5 de `2026-12-03-cleon-pro-design.md`.

## 1. But

Une organisation achète Cléon Business sur `somalabs.me/onepass/business`, paie avec Stripe, crée son organisation dans l'app et ses membres reçoivent le niveau Business tant que l'organisation est payée. Prix : 6 $ par membre et par mois, facturé à l'année (72 $ par siège et par an).

Terminé quand : en mode test Stripe, un achat crée une souscription, l'organisation se crée avec le code reçu, le nombre de sièges suit les membres, une annulation retire Business après 14 jours, les tests passent, et la page Business est prête (construite et vérifiée en local, pas publiée sans accord).

Hors champ : le mode live Stripe (produits, clés, webhook live), le déploiement, la console web d'administration (E8), la taxe (Stripe Tax), les factures par virement, Android et le web.

## 2. Ce qui existe

- Le serveur d'organisation est le `mailbox` (Supabase). Une organisation est une boîte de plan `org`, créée avec une invitation de plan `org` que l'opérateur fabrique à la main (`hosted-admin.sh invite org 1 7`).
- L'app crée l'organisation avec l'URL du serveur et ce code (`OrgCreateSheet`, `beginOrgCreation(name:serverURL:serverInvite:)`).
- Chaque membre actif a une clé sur la boîte de l'organisation, accordée par un gestionnaire avec `api_grant_credential`, étiquette `org-member` : rôle écriture ou gestion pour un membre actif, lecture pour un membre suspendu, révoquée pour un membre retiré. Les liens d'invitation ont des clés d'étiquette `org-invite`, révoquées dès que le membre est accordé.
- Côté app, `OrgStanding(memberActive:billingActive:)` existe et `billingActive` vaut la constante `OrgStanding.businessBillingExists = false`.
- La landing a déjà Stripe (dépôt Karla : `lib/reserve/checkout.ts`, webhook `app/api/stripe/webhook`). Elle n'a pas de clé Stripe en local.

## 3. Approches

**A. La facturation vit dans le `mailbox` (recommandée).** Une nouvelle fonction `org-billing` sur le projet Supabase du mailbox crée la session Checkout, reçoit les webhooks Stripe, met à jour les sièges et répond à l'app. Les tables de facturation sont dans la même base que les organisations, donc le comptage des sièges est une requête SQL et le lien entre paiement et organisation se fait au moment où l'invitation est dépensée. Conforme à la spec Pro (section 4, « la facturation vit côté serveur d'organisation »).

**B. La facturation vit dans la landing.** La landing a déjà Stripe. Mais elle devrait écrire dans la base du mailbox (invitations, statut) et lire ses clés pour compter les sièges : deux projets couplés, une clé de service du mailbox dans la landing. Rejeté.

**C. Stripe Payment Links et saisie manuelle.** Un lien de paiement, puis l'opérateur fabrique l'invitation à la main. Zéro code, mais pas de sièges, pas de statut dans l'app. Rejeté : l'app ne pourrait jamais savoir si l'organisation a payé.

## 4. Décisions (à confirmer par Quentin)

- **D1. Business seulement par le serveur hébergé de Soma.** Un build du store n'accorde Business que pour une organisation sur le serveur hébergé (URL connue de l'app). Un serveur auto-hébergé pourrait répondre « payé » à volonté. Les auto-hébergeurs gardent tout dans un build compilé depuis les sources (AGPL), comme aujourd'hui.
- **D2. Un siège = une clé de membre active sur la boîte de l'organisation.** Clé accordée (pas inscrite), non révoquée, rôle écriture ou gestion. Un membre suspendu (rôle lecture) n'est pas facturé. Minimum 1 siège. Les clés `org-invite` de moins de 8 jours ne comptent pas (un lien vit au plus 168 heures) ; plus vieilles, elles comptent, pour qu'une étiquette choisie par le client ne serve pas à cacher un membre.
- **D3. Sièges en plus facturés tout de suite au prorata, sièges en moins à l'échéance.** Une synchro quotidienne compare le compte au nombre facturé : en hausse, Stripe facture le prorata de l'année restante (`proration_behavior: always_invoice`) ; en baisse, la quantité baisse sans avoir (`none`), donc la prochaine facture annuelle est plus petite.
- **D4. Le code d'organisation est remis sur la page de succès.** Après paiement, la page `somalabs.me/onepass/business/welcome` montre le code d'invitation et l'adresse du serveur, avec un bouton « Ouvrir dans Cléon ». Le code reste récupérable avec l'identifiant de session Checkout jusqu'à la création de l'organisation (30 jours au plus), puis il est effacé. Stripe envoie le reçu ; pas d'email de notre côté dans cette étape.
- **D5. Statuts.** `active` (Stripe `active`, `trialing`), `past_due` (`past_due`, `unpaid`), `canceled` (`canceled`, `incomplete_expired`). Business est accordé en `active` et `past_due`, et 14 jours après `canceled` (`grace_until`). Pas d'essai gratuit pour Business.
- **D6. Gestion de l'abonnement par le portail client Stripe.** La page Business a un lien « Gérer l'abonnement » vers le portail client Stripe (connexion par email, configuré dans le tableau de bord). Carte, factures, annulation y vivent. Rien à coder de notre côté.

## 5. Conception

### 5.1 Base (migration `mailbox`)

Schéma `onepass_mailbox`, propriétaire `onepass_mailbox_owner`, aucune politique pour les rôles client.

```
org_billing
  id                 uuid, clé
  stripe_customer    text, unique
  stripe_subscription text, unique
  status             text  'active' | 'past_due' | 'canceled'
  seats_billed       integer >= 1
  period_end         timestamptz
  grace_until        timestamptz, null sauf après canceled
  invite_hash        bytea(32), unique : SHA-256 du code d'invitation plan org
  invite_sealed      bytea, null après création : le code chiffré (AES-GCM, clé de la fonction)
  checkout_session   text, unique
  org_mailbox        bytea(16), null avant création, unique, référence mailboxes
  created_at, updated_at

stripe_events
  id text clé, received_at : événements déjà traités (idempotence), purgés après 30 jours
```

- Un déclencheur `after insert` sur `mailboxes` : si le plan est `org` et que `current_setting('onepass.invite', true)` (que `api_create_mailbox` règle avant l'insertion) correspond à `invite_hash`, il écrit `org_mailbox` et efface `invite_sealed`. `api_create_mailbox` ne change pas.
- `org_seat_count(org_mailbox)` : la règle D2, en SQL.
- `org_standing(org_mailbox)` : `status`, `grace_until`, `period_end`, pour l'app.
- Fonctions `security definer` réservées à un nouveau rôle `onepass_mailbox_billing`, celui de la fonction `org-billing`.

### 5.2 Fonction `org-billing` (Deno, `verify_jwt = false`)

| Route | Qui | Fait |
|---|---|---|
| `POST /v1/checkout` | formulaire de la page Business (non signé) | valide `seats` (1 à 1000) et `email`, crée la session Checkout (abonnement annuel, prix `cleon_business_annual`, quantité = sièges, `allowed_payment_method_types: ["card"]`), répond `303` vers Stripe |
| `GET /v1/checkout/{session}` | page de succès | si la session est payée et liée : `{ invite, server_url }` tant que l'organisation n'est pas créée, sinon `{ created: true }` ; `404` sinon |
| `POST /v1/stripe/webhook` | Stripe | vérifie la signature (`constructEventAsync`), ignore un événement déjà vu, traite `checkout.session.completed` (fabrique l'invitation plan `org`, 1 usage, 30 jours, écrit la ligne), `customer.subscription.updated` et `.deleted` (statut, `period_end`, `grace_until`) |
| `POST /v1/cron/seats` | pg_cron, `Bearer` clé cron | pour chaque organisation créée et non annulée, compare `org_seat_count` à `seats_billed` et met à jour la quantité Stripe (D3) |
| `GET /v1/orgs/{org_mailbox}/standing` | l'app | `{ status, grace_until, period_end }`, `404` si l'organisation n'a pas de facturation |

- La route `standing` n'est pas signée : elle ne dit que le statut d'une organisation dont il faut connaître l'identifiant aléatoire de 16 octets. Elle ne donne ni sièges, ni client, ni email.
- Secrets : `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_BUSINESS`, `ORG_BILLING_DB_URL`, `ORG_BILLING_SEAL_KEY`, `MAILBOX_CRON_KEY`, `ORG_BILLING_SUCCESS_URL`, `ORG_BILLING_CANCEL_URL`, `MAILBOX_PUBLIC_URL` (l'adresse du serveur montrée à l'acheteur). Sans clé Stripe, la fonction refuse de démarrer : un auto-hébergeur ne la déploie pas.
- Le prix est un `Price` Stripe (7 200 cents USD, `recurring.interval = year`, par unité) créé par un script `mailbox/scripts/stripe-setup.ts` qui refuse une clé `sk_live_` sans `--live`. Seul le mode test est lancé dans cette étape.
- Une erreur Stripe dans le webhook répond `500` (Stripe réessaie) ; une signature fausse `400`.

### 5.3 App

- `OrgBillingClient` (VaultKit) : `GET <base>/org-billing/v1/orgs/{id}/standing`, décodage strict, et la règle D5 en fonction pure `billingActive(standing, now)`.
- `OrgStanding.businessBillingExists` disparaît. `orgStanding` dans `AppModel+Entitlement.swift` prend `billingActive` du dernier statut connu de chaque organisation, à `false` pour un serveur qui n'est pas le serveur hébergé (D1).
- Le statut est relu au lancement, au retour au premier plan, au plus une fois par heure. Hors ligne, le dernier statut connu reste valable : le cache du niveau (30 jours, `EntitlementCache`) couvre déjà ce cas.
- `OrgCreateSheet` accepte le lien `onepass://org/create?invite=<code>&server=<url>` de la page de succès et pré-remplit les deux champs. Le serveur doit être le serveur hébergé, sinon le lien est refusé.

### 5.4 Page Business (landing)

- `app/[lang]/onepass/business/page.tsx` (anglais et français, ton du site), au style de `/onepass` : ce que donne Business (Pro pour chaque membre, organisation, rôles, console), le prix (6 $ par membre et par mois, facturé à l'année), un formulaire (nombre de sièges, email) qui poste vers `org-billing/v1/checkout`, et le lien du portail client (D6).
- `app/[lang]/onepass/business/welcome/page.tsx` : lit `session_id`, appelle `GET /v1/checkout/{session}` côté serveur, montre le code, l'adresse du serveur et le bouton « Ouvrir dans Cléon ».
- Travail dans un clone à part de `Soma_Landing_Page` (le checkout est partagé), branche tirée d'`origin/main`, ni poussée ni déployée sans accord.

## 6. Tests

- SQL (`mailbox/scripts/sql-test.sh`) : déclencheur de liaison (bon code, mauvais code, plan non `org`), `org_seat_count` (actif, suspendu, révoqué, lien récent et ancien, minimum 1), privilèges (aucun rôle client ne lit `org_billing`).
- Deno : signature de webhook (bonne, fausse, rejouée), chaque type d'événement, idempotence, `checkout` (validation, paramètres envoyés à Stripe, avec un faux client Stripe), `cron/seats` (hausse, baisse, égal), `standing` et `GET checkout`.
- Swift : décodage de `standing`, `billingActive` (chaque statut, `grace_until` passé ou non), D1 (serveur non hébergé), lien `onepass://org/create`.
- Bout en bout en mode test Stripe, sur la pile Supabase locale : session Checkout payée avec la carte `4242 4242 4242 4242`, webhook rejoué vers la fonction locale, organisation créée avec le code (test Rust `org_e2e` ou l'app au simulateur), un membre ajouté puis la synchro des sièges, annulation puis `grace_until`.
- Landing : tests unitaires des deux pages (formulaire, rendu du code), `npm run build`, capture des deux pages.

## 7. Ce qu'il faut de Quentin

- Une clé Stripe de test (`sk_test_...`) pour le compte Soma Labs, et l'accord pour installer la CLI Stripe (Homebrew) qui transfère les webhooks de test en local. Sans la CLI, les événements de test sont relus par l'API Stripe et rejoués signés vers la fonction locale.
- La confirmation de D1 à D6.
- Plus tard, hors de cette étape : prix live, déploiement de `org-billing`, webhook live, mise en ligne de la page.
