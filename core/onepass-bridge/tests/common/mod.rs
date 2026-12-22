//! In-memory vault with fictional data for the service tests.

#![allow(dead_code)]

use onepass_bridge::pending::PendingStore;
use onepass_bridge::service::{AccountTag, VaultAccess, VaultInfo, VaultStatus};
use onepass_bridge::{AppErrorCode, BridgeError, Result};
use onepass_core::Id;
use onepass_core::autofill_history::{AutofillEvent, ClientContext, MAX_CHOICES};
use onepass_core::fill_plan::context::FieldRole;
use onepass_core::fill_plan::intent::Intent;
use onepass_core::model::usage::SiteUsage;
use onepass_core::model::{
    Address, FieldValue, Item, ItemType, ItemUrl, LoginMethod, MatchRule, PasskeyCredential,
    Provider, new_item,
};
use onepass_core::model::{KeyUseAction, KeyUseChannel};
use time::{Date, Month, OffsetDateTime};
use zeroize::Zeroizing;

/// Fictional TOTP secret of the Atlas Cloud login.
pub const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
pub const ATLAS_PASSWORD: &str = "Atl4s-Pass-0001";
pub const ADMIN_PASSWORD: &str = "Adm1n-Pass-0002";
pub const ARCHIVED_PASSWORD: &str = "Old-Pass-0003";
pub const HIDDEN_PASSWORD: &str = "Hidden-Pass-0004";
pub const GOOGLE_PERSO_PASSWORD: &str = "G-Perso-0005";
pub const GOOGLE_PRO_PASSWORD: &str = "G-Pro-0006";
pub const REPROMPT_PASSWORD: &str = "Repr-Pass-0007";
pub const NOAUTO_PASSWORD: &str = "NoAuto-Pass-0008";
pub const WALLET_SECRET: &str = "wallet-seed-0009";
pub const CARD_NUMBER: &str = "4242 4242 4242 4242";
pub const CARD_CVV: &str = "737";

/// Every secret of the fixture, for leak checks.
pub const SECRETS: [&str; 12] = [
    TOTP_SECRET,
    ATLAS_PASSWORD,
    ADMIN_PASSWORD,
    ARCHIVED_PASSWORD,
    HIDDEN_PASSWORD,
    GOOGLE_PERSO_PASSWORD,
    GOOGLE_PRO_PASSWORD,
    REPROMPT_PASSWORD,
    NOAUTO_PASSWORD,
    WALLET_SECRET,
    CARD_NUMBER,
    "4242424242424242",
];

pub struct Ids {
    pub perso: Id,
    pub pro: Id,
    pub atlas: Id,
    pub admin: Id,
    pub archived: Id,
    pub hidden: Id,
    pub wallet: Id,
    pub card: Id,
    pub identity: Id,
    pub google_perso: Id,
    pub google_pro: Id,
    pub docs: Id,
    pub reprompt: Id,
    pub noauto: Id,
}

pub struct FakeVault {
    pub locked: bool,
    pub approve_reprompt: bool,
    pub vaults: Vec<VaultInfo>,
    pub items: Vec<Item>,
    /// The autofill history, as `Repository::record_autofill_event` keeps it.
    pub history: Vec<AutofillEvent>,
    /// The switch of the history, off: events are dropped.
    pub history_off: bool,
    /// Key of the account every host routes to (`items_for`), once the
    /// vaults are tagged with `two_accounts`.
    pub routed: String,
    /// What the host was told: the origin host of each `unlock`, of each
    /// reprompt (with its item), each secret served, the client's pairing.
    pub unlocks: Vec<Option<String>>,
    pub reprompts: Vec<(Id, Option<String>)>,
    pub served: Vec<(&'static str, Id, Option<String>)>,
    pub client: Option<[u8; 16]>,
    /// `delete` of this item fails (a host write error), nothing deleted.
    pub fail_delete: Option<Id>,
    /// `status` fails with this error (a store read that failed), not locked.
    pub fail_status: Option<AppErrorCode>,
    /// Open and sign in: pending sign-ins, when a test sets a directory.
    pub pending: Option<PendingStore>,
    /// Key usage log writes: item, channel, action, client, field.
    pub key_uses: Vec<(Id, KeyUseChannel, KeyUseAction, String, String)>,
    /// Over-sharing notes: site, item, roles, intent.
    pub shared: Vec<(String, Id, Vec<FieldRole>, Intent)>,
}

/// Account key and label of the fixture's second account (`two_accounts`).
pub const WORK_KEY: &str = "0123456789abcdef0123456789abcdef";
pub const WORK_LABEL: &str = "Soma Labs";
pub const PRIMARY_KEY: &str = "primary";
pub const PRIMARY_LABEL: &str = "Personal";

fn set(item: &mut Item, field: &str, value: FieldValue) {
    item.field_mut(field).expect(field).value = value;
}

fn pw(s: &str) -> FieldValue {
    FieldValue::Password(Zeroizing::new(s.to_owned()))
}

fn url(item: &mut Item, u: &str, rule: MatchRule) {
    item.urls.push(ItemUrl {
        label: "site web".into(),
        url: u.into(),
        rule,
        primary: item.urls.is_empty(),
    });
}

fn login(vault: Id, title: &str, user: &str, pass: &str, u: &str, rule: MatchRule) -> Item {
    let mut i = new_item(ItemType::Login, vault, title);
    set(&mut i, "username", FieldValue::Text(user.into()));
    set(&mut i, "password", pw(pass));
    url(&mut i, u, rule);
    i
}

impl FakeVault {
    pub fn new() -> (FakeVault, Ids) {
        let perso = VaultInfo {
            id: Id::new(),
            name: "Personnel".into(),
            color: Some("#5856D6".into()),
            account: None,
            personal: true,
            shared: false,
        };
        let pro = VaultInfo {
            id: Id::new(),
            name: "Atlas".into(),
            color: None,
            account: None,
            personal: true,
            shared: false,
        };
        let p = perso.id;

        let mut atlas = login(
            p,
            "Atlas Cloud",
            "alex@atlas.dev",
            ATLAS_PASSWORD,
            "https://atlas-cloud.test",
            MatchRule::Domain,
        );
        set(
            &mut atlas,
            "totp",
            FieldValue::Otp(Zeroizing::new(format!(
                "otpauth://totp/Atlas:alex@atlas.dev?secret={TOTP_SECRET}&issuer=Atlas"
            ))),
        );

        let admin = login(
            pro.id,
            "Atlas admin",
            "admin@atlas.dev",
            ADMIN_PASSWORD,
            "https://admin.atlas-cloud.test",
            MatchRule::ExactHost,
        );

        let mut archived = login(
            p,
            "Atlas ancien",
            "alex@atlas.dev",
            ARCHIVED_PASSWORD,
            "https://atlas-cloud.test",
            MatchRule::Domain,
        );
        archived.archived = true;

        let mut hidden = login(
            p,
            "Atlas cache",
            "alex@atlas.dev",
            HIDDEN_PASSWORD,
            "https://atlas-cloud.test",
            MatchRule::Domain,
        );
        hidden.hide_from_autofill = true;

        let mut wallet = new_item(ItemType::CryptoWallet, p, "Atlas wallet");
        wallet.sections[0].fields.push(onepass_core::model::Field {
            id: "seed".into(),
            label: "Seed".into(),
            kind: onepass_core::model::FieldType::Concealed,
            value: FieldValue::Concealed(Zeroizing::new(WALLET_SECRET.into())),
            required: false,
            repeatable: false,
            autofill: true,
        });
        url(&mut wallet, "https://atlas-cloud.test", MatchRule::Domain);

        let mut card = new_item(ItemType::CreditCard, p, "Carte Atlas");
        set(
            &mut card,
            "cardholder",
            FieldValue::Text("Alex Martin".into()),
        );
        set(
            &mut card,
            "number",
            FieldValue::Concealed(Zeroizing::new(CARD_NUMBER.into())),
        );
        set(
            &mut card,
            "expiry",
            FieldValue::MonthYear {
                year: 2029,
                month: 4,
            },
        );
        set(
            &mut card,
            "cvv",
            FieldValue::Concealed(Zeroizing::new(CARD_CVV.into())),
        );

        let mut identity = new_item(ItemType::Identity, p, "Alex Martin");
        set(&mut identity, "first_name", FieldValue::Text("Alex".into()));
        set(
            &mut identity,
            "last_name",
            FieldValue::Text("Martin".into()),
        );
        set(
            &mut identity,
            "email",
            FieldValue::Email("alex@atlas.dev".into()),
        );
        set(
            &mut identity,
            "mobile_phone",
            FieldValue::Phone("+33 6 00 00 00 00".into()),
        );
        set(
            &mut identity,
            "birth_date",
            FieldValue::Date(Date::from_calendar_date(1990, Month::May, 17).expect("date")),
        );
        set(
            &mut identity,
            "address",
            FieldValue::Address(Address {
                line1: "1 rue de l'Exemple".into(),
                line2: String::new(),
                city: "Lyon".into(),
                postal_code: "69000".into(),
                region: "Rhone".into(),
                country: "FR".into(),
            }),
        );
        set(&mut identity, "company", FieldValue::Text("Atlas".into()));

        let google_perso = login(
            p,
            "Google perso",
            "alex.perso@example.com",
            GOOGLE_PERSO_PASSWORD,
            "https://accounts.google.com",
            MatchRule::ExactHost,
        );
        let google_pro = login(
            pro.id,
            "Google pro",
            "alex.pro@example.com",
            GOOGLE_PRO_PASSWORD,
            "https://accounts.google.com",
            MatchRule::ExactHost,
        );

        let mut docs = new_item(ItemType::Login, p, "Atlas Docs");
        url(
            &mut docs,
            "https://docs.atlas-cloud.test",
            MatchRule::ExactHost,
        );
        docs.login_methods.push(LoginMethod::Provider {
            provider: Provider::Google,
            account: google_perso.id,
            relay_email: None,
        });

        let mut reprompt = login(
            p,
            "Atlas coffre",
            "alex@atlas.dev",
            REPROMPT_PASSWORD,
            "https://vault.atlas-cloud.test",
            MatchRule::ExactHost,
        );
        reprompt.reprompt = true;

        let mut noauto = login(
            p,
            "Atlas sans autofill",
            "alex@atlas.dev",
            NOAUTO_PASSWORD,
            "https://noauto.atlas-cloud.test",
            MatchRule::ExactHost,
        );
        noauto.field_mut("password").expect("password").autofill = false;

        let ids = Ids {
            perso: perso.id,
            pro: pro.id,
            atlas: atlas.id,
            admin: admin.id,
            archived: archived.id,
            hidden: hidden.id,
            wallet: wallet.id,
            card: card.id,
            identity: identity.id,
            google_perso: google_perso.id,
            google_pro: google_pro.id,
            docs: docs.id,
            reprompt: reprompt.id,
            noauto: noauto.id,
        };
        let vault = FakeVault {
            pending: None,
            key_uses: Vec::new(),
            shared: Vec::new(),
            locked: false,
            approve_reprompt: false,
            history: Vec::new(),
            history_off: false,
            routed: PRIMARY_KEY.to_owned(),
            unlocks: Vec::new(),
            reprompts: Vec::new(),
            served: Vec::new(),
            client: None,
            fail_delete: None,
            fail_status: None,
            vaults: vec![perso, pro],
            items: vec![
                atlas,
                admin,
                archived,
                hidden,
                wallet,
                card,
                identity,
                google_perso,
                google_pro,
                docs,
                reprompt,
                noauto,
            ],
        };
        (vault, ids)
    }

    /// The host serves two accounts: the personal vault is the primary
    /// account's, the `pro` vault the added account's.
    pub fn two_accounts(&mut self) {
        let tag = |key: &str, label: &str| {
            Some(AccountTag {
                key: key.to_owned(),
                label: label.to_owned(),
                behind: false,
            })
        };
        self.vaults[0].account = tag(PRIMARY_KEY, PRIMARY_LABEL);
        self.vaults[1].account = tag(WORK_KEY, WORK_LABEL);
    }

    /// Add a login with one URL to the personal vault.
    pub fn add_login(&mut self, title: &str, user: &str, u: &str, rule: MatchRule) -> Id {
        self.add_login_in(self.vaults[0].id, title, user, u, rule)
    }

    /// Add a login with one URL to `vault`.
    pub fn add_login_in(
        &mut self,
        vault: Id,
        title: &str,
        user: &str,
        u: &str,
        rule: MatchRule,
    ) -> Id {
        let item = login(vault, title, user, "Twin-Pass-0011", u, rule);
        let id = item.id;
        self.items.push(item);
        id
    }

    /// Give the item a fresh ES256 passkey for `rp_id`, in a copy of its
    /// repeatable `passkeys` field: the credential, private key included.
    pub fn add_passkey(
        &mut self,
        item_id: Id,
        rp_id: &str,
        user_name: &str,
        user_handle: &[u8],
    ) -> PasskeyCredential {
        let cred = onepass_core::webauthn::new_credential(
            rp_id,
            user_name,
            user_handle,
            OffsetDateTime::UNIX_EPOCH,
        )
        .expect("passkey");
        let item = self
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .expect("item");
        let field = item
            .sections
            .iter_mut()
            .flat_map(|s| s.fields.iter_mut())
            .find(|f| f.id == "passkeys")
            .expect("passkeys field");
        if field.value == FieldValue::Empty {
            field.value = FieldValue::Passkey(cred.clone());
        } else {
            let mut copy = field.clone();
            copy.value = FieldValue::Passkey(cred.clone());
            item.sections[0].fields.push(copy);
        }
        cred
    }

    /// Every passkey of an item.
    pub fn passkeys(&self, item_id: Id) -> Vec<PasskeyCredential> {
        self.item(item_id)
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .filter_map(|f| match &f.value {
                FieldValue::Passkey(p) => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn item(&self, id: Id) -> &Item {
        self.items.iter().find(|i| i.id == id).expect("item")
    }

    fn info(&self, id: Id) -> VaultInfo {
        self.vaults
            .iter()
            .find(|v| v.id == id)
            .cloned()
            .expect("vault")
    }
}

impl VaultAccess for FakeVault {
    fn take_pending_sign_in(&mut self, origin: &str, top_origin: &str, now: u64) -> Option<Id> {
        self.pending.as_ref()?.take(origin, top_origin, now)
    }

    fn checked_status(&self) -> Result<VaultStatus> {
        match self.fail_status {
            Some(code) => Err(BridgeError::App(code)),
            None => Ok(self.status()),
        }
    }

    fn status(&self) -> VaultStatus {
        VaultStatus {
            locked: self.locked,
            account: "alex@atlas.dev".into(),
            vaults: self.vaults.len(),
        }
    }

    fn unlock(&mut self, origin_host: Option<&str>) -> Result<bool> {
        self.unlocks.push(origin_host.map(str::to_owned));
        self.locked = false;
        Ok(true)
    }

    fn vaults_for(&self, _host: &str) -> Result<Vec<VaultInfo>> {
        // As the app: the routed account's vaults first, the others behind.
        let mut all = self.vaults()?;
        for v in &mut all {
            if let Some(a) = &mut v.account {
                a.behind = a.key != self.routed;
            }
        }
        all.sort_by_key(|v| v.account.as_ref().is_some_and(|a| a.behind));
        Ok(all)
    }

    fn bind_client(&mut self, pairing_id: &[u8; 16]) {
        self.client = Some(*pairing_id);
    }

    fn secret_served(&mut self, kind: &'static str, item_id: Id, account: Option<&str>) {
        self.served
            .push((kind, item_id, account.map(str::to_owned)));
    }

    fn vaults(&self) -> Result<Vec<VaultInfo>> {
        if self.locked {
            return Err(BridgeError::App(AppErrorCode::Locked));
        }
        Ok(self.vaults.clone())
    }

    fn items(&mut self) -> Result<Vec<(VaultInfo, Item)>> {
        if self.locked {
            return Err(BridgeError::App(AppErrorCode::Locked));
        }
        Ok(self
            .items
            .iter()
            .map(|i| (self.info(i.vault_id), i.clone()))
            .collect())
    }

    fn items_for(&mut self, _host: &str) -> Result<Vec<(VaultInfo, Item)>> {
        // As the app: the routed account's items first, the others behind.
        let mut all = self.items()?;
        for (v, _) in &mut all {
            if let Some(a) = &mut v.account {
                a.behind = a.key != self.routed;
            }
        }
        all.sort_by_key(|(v, _)| v.account.as_ref().is_some_and(|a| a.behind));
        Ok(all)
    }

    fn save(&mut self, vault_id: Id, mut item: Item) -> Result<()> {
        item.vault_id = vault_id;
        match self.items.iter_mut().find(|i| i.id == item.id) {
            Some(slot) => *slot = item,
            None => self.items.push(item),
        }
        Ok(())
    }

    fn delete(&mut self, _vault_id: Id, item_id: Id) -> Result<()> {
        if self.fail_delete == Some(item_id) {
            return Err(BridgeError::App(AppErrorCode::Internal));
        }
        let before = self.items.len();
        self.items.retain(|i| i.id != item_id);
        if self.items.len() == before {
            return Err(BridgeError::App(AppErrorCode::NotFound));
        }
        Ok(())
    }

    fn approve_reprompt(&mut self, item_id: Id, origin_host: Option<&str>) -> bool {
        self.reprompts
            .push((item_id, origin_host.map(str::to_owned)));
        self.approve_reprompt
    }

    fn record_usage(
        &mut self,
        _vault_id: Id,
        item_id: Id,
        u: SiteUsage,
        now: OffsetDateTime,
        forced: bool,
    ) -> Result<bool> {
        // As `Repository::record_usage`: `forced`, or another live item of
        // the vault used the site after this one.
        let vault = self.item(item_id).vault_id;
        let own = self.item(item_id).site_last_at(&u.site);
        let force = self
            .items
            .iter()
            .filter(|i| i.id != item_id && i.vault_id == vault)
            .filter(|i| !i.archived && i.trashed_at.is_none())
            .filter_map(|i| i.site_last_at(&u.site))
            .any(|at| own.is_some_and(|o| at > o));
        let item = self
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or(BridgeError::App(AppErrorCode::NotFound))?;
        Ok(item.note_usage_with(u, now, force || forced))
    }

    fn record_key_use(
        &mut self,
        _vault_id: Id,
        item_id: Id,
        channel: KeyUseChannel,
        action: KeyUseAction,
        client: &str,
        field: &str,
    ) -> Result<()> {
        self.key_uses.push((
            item_id,
            channel,
            action,
            client.to_owned(),
            field.to_owned(),
        ));
        Ok(())
    }

    fn forget_site_usage(&mut self, site: &str) -> Result<usize> {
        // As `Repository::forget_site_usage`: the site's history goes too.
        self.history.retain(|e| e.site != site);
        let now = OffsetDateTime::now_utc();
        let mut rewritten = 0;
        for item in &mut self.items {
            if item.forget_site_usage(site, now) {
                rewritten += 1;
            }
        }
        Ok(rewritten)
    }
    fn record_shared_fields(
        &mut self,
        site: &str,
        item_id: Id,
        roles: &[FieldRole],
        intent: Intent,
        _: OffsetDateTime,
    ) -> Result<bool> {
        self.shared
            .push((site.to_owned(), item_id, roles.to_vec(), intent));
        Ok(true)
    }
    fn record_autofill_event(&mut self, ev: AutofillEvent) -> Result<bool> {
        let ev = ev
            .validated()
            .map_err(|_| BridgeError::App(AppErrorCode::Invalid))?;
        if self.history_off {
            return Ok(false);
        }
        self.history.push(ev);
        Ok(true)
    }

    fn autofill_affinity(
        &mut self,
        site: &str,
        client: &ClientContext,
        now: OffsetDateTime,
    ) -> Result<std::collections::BTreeMap<Id, i64>> {
        let evs: Vec<AutofillEvent> = self
            .history
            .iter()
            .filter(|e| e.site == site)
            .cloned()
            .collect();
        Ok(onepass_core::fill_plan::learned::affinity(
            &evs, client, now,
        ))
    }

    fn autofill_choices(
        &mut self,
        client: &ClientContext,
        _: OffsetDateTime,
    ) -> Result<Vec<AutofillEvent>> {
        // As `Repository::autofill_choices`: newest first, bounded.
        Ok(self
            .history
            .iter()
            .rev()
            .filter(|e| e.is_choice() && e.client.same_context(client))
            .take(MAX_CHOICES)
            .cloned()
            .collect())
    }

    fn autofill_history_records(&mut self) -> Result<bool> {
        Ok(!self.history_off)
    }
}
