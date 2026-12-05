# Manual test of API key rotation (real tokens)

Automated tests use a fake provider. These steps need your own tokens, so they
run on your machine only. Use throwaway keys. Never paste a real key in a chat.

Setup: `cargo build -p onepass-cli`, then `alias op=./core/target/debug/onepass`.
Create a test vault item per provider (title `rot-<provider>`), with a `key`
field holding the current key. Check after each step with `op rotate rot-x status`
(prints dates and history, never a value).

## 1. GitHub personal token (assisted)
1. `op rotate set rot-gh --provider github_pat --every 90 --warn 7 --grace 1`
2. Create a new fine-grained PAT on github.com, then
   `pbpaste | op rotate rot-gh --value-stdin`
3. Expect: verified against `GET /user`, value replaced, old one kept in history
   with "revoke at the provider". Revoke it on GitHub, then
   `op rotate rot-gh revoked --index 1`.
4. Negative: paste an invalid string, expect "failed the check", old key intact.

## 2. GitHub App (automatic)
Admin item holds the app private key (PEM). `op rotate set rot-ghapp --provider github_app --admin <admin item> --param installation_id=<id>` then `op rotate rot-ghapp`.
Expect a fresh installation token (1 h life), verified.

## 3. OpenAI (automatic)
Admin item = admin key (`sk-admin-...`). `op rotate set rot-oai --provider openai --admin <admin item> --param project_id=<proj_...> --key-id <service account id>`, then `op rotate rot-oai`.
Expect: new service account key, `GET /v1/models` check, old service account deleted (after grace 0). Confirm in the OpenAI dashboard.

## 4. Azure / Entra (automatic)
Admin item holds a client id, tenant and secret with `Application.ReadWrite.OwnedBy`.
`op rotate set rot-az --provider azure --admin <admin item> --param tenant_id=<t> --param app_object_id=<o> --key-id <current keyId>`, then `op rotate rot-az`.
Expect: new client secret added, token request check, old secret removed. Check the app registration in the portal.

## 5. Stripe (assisted)
`op rotate set rot-st --provider stripe --every 90`, create a restricted key in the Dashboard, then `pbpaste | op rotate rot-st --value-stdin`.
Expect: `GET /v1/balance` 200 or 403 accepted, 401 rejected. Roll the old key in the Dashboard.

## 6. Due run and failure paths
- `op rotate --due --dry-run` lists what would run, calls nothing.
- Set `--every 1` on a test item, move the clock or edit the last date, `op rotate --due`.
- Revoke the admin key at the provider and rotate: expect "provider refused the admin access", old key intact, Watchtower card "Failed rotations" in the app.
- Unplug the network: expect "provider can't be reached", nothing changed.

## 7. App and MCP
- App: open the item, Rotation section, run Rotate now, then check the reminders (set `--warn` large) and Watchtower cards.
- MCP: from an agent with write scope on the item, call `rotate_secret {ref}`. Expect status and dates only, an approval prompt, and no key in the reply. An assisted provider must be refused.
