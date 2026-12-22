#![no_main]

//! One request of a client (extension or fill helper, both hostile once a
//! browser is taken over) through the bridge service, over two logins and
//! two choices of the history. The first byte picks the client. Nothing may
//! panic, a request that parses says the same once written again, and a
//! password only leaves in the answer to an operation that serves one.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use onepass_bridge::Result;
use onepass_bridge::api::Request;
use onepass_bridge::audit::MemoryAudit;
use onepass_bridge::service::{ClientKind, Service, VaultAccess, VaultInfo, VaultStatus};
use onepass_core::Id;
use onepass_core::autofill_history::{
    AutofillAction, AutofillEvent, BrowserKind, ClientContext, EventSource,
};
use onepass_core::model::usage::SiteUsage;
use onepass_core::model::{FieldValue, Item, ItemType, ItemUrl, MatchRule, new_item};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const PASSWORD: &str = "fuzz-secret-value";
const SITE: &str = "https://atlas-cloud.test";
const APP: &str = "macapp://com.example.atlas";

struct Fixed {
    vaults: Vec<VaultInfo>,
    items: Vec<(VaultInfo, Item)>,
    history: Vec<AutofillEvent>,
}

fn at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(i64::try_from(NOW).unwrap()).unwrap()
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let vaults: Vec<VaultInfo> = [(1u8, true), (2, false)]
            .into_iter()
            .map(|(n, personal)| VaultInfo {
                id: Id([n; 16]),
                name: format!("vault {n}"),
                color: None,
                account: None,
                personal,
                shared: !personal,
            })
            .collect();
        let items: Vec<(VaultInfo, Item)> = vaults
            .iter()
            .zip(["alex@atlas.test", "lea@client.test"])
            .enumerate()
            .map(|(n, (vault, user))| {
                let mut i = new_item(ItemType::Login, vault.id, "Atlas");
                i.id = Id([u8::try_from(n).unwrap() + 11; 16]);
                i.field_mut("username").unwrap().value = FieldValue::Text(user.into());
                i.field_mut("password").unwrap().value =
                    FieldValue::Password(Zeroizing::new(PASSWORD.into()));
                for u in [SITE, APP] {
                    i.urls.push(ItemUrl {
                        label: String::new(),
                        url: u.into(),
                        rule: MatchRule::Domain,
                        primary: false,
                    });
                }
                (vault.clone(), i)
            })
            .collect();
        let history = ["atlas-cloud.test", APP]
            .into_iter()
            .map(|site| AutofillEvent {
                at: at(),
                action: AutofillAction::Picked,
                source: EventSource::Extension,
                site: site.into(),
                item_id: Some(items[1].1.id),
                rank: None,
                shown: Vec::new(),
                client: client(),
                device_id: None,
            })
            .collect();
        Fixed {
            vaults,
            items,
            history,
        }
    })
}

fn client() -> ClientContext {
    ClientContext {
        browser: BrowserKind::Chrome,
        profile_id: Some("p".into()),
        profile_name: None,
    }
}

struct Vault;

impl VaultAccess for Vault {
    fn status(&self) -> VaultStatus {
        VaultStatus {
            locked: false,
            account: "fuzz".into(),
            vaults: fixed().vaults.len(),
        }
    }
    fn unlock(&mut self, _: Option<&str>) -> Result<bool> {
        Ok(true)
    }
    fn vaults(&self) -> Result<Vec<VaultInfo>> {
        Ok(fixed().vaults.clone())
    }
    fn items(&mut self) -> Result<Vec<(VaultInfo, Item)>> {
        Ok(fixed().items.clone())
    }
    fn save(&mut self, _: Id, _: Item) -> Result<()> {
        Ok(())
    }
    fn delete(&mut self, _: Id, _: Id) -> Result<()> {
        Ok(())
    }
    fn approve_reprompt(&mut self, _: Id, _: Option<&str>) -> bool {
        true
    }
    fn record_usage(
        &mut self,
        _: Id,
        _: Id,
        _: SiteUsage,
        _: OffsetDateTime,
        _: bool,
    ) -> Result<bool> {
        Ok(true)
    }
    fn forget_site_usage(&mut self, _: &str) -> Result<usize> {
        Ok(0)
    }
    fn autofill_affinity(
        &mut self,
        _: &str,
        _: &ClientContext,
        _: OffsetDateTime,
    ) -> Result<BTreeMap<Id, i64>> {
        Ok(BTreeMap::new())
    }
    fn autofill_choices(
        &mut self,
        _: &ClientContext,
        _: OffsetDateTime,
    ) -> Result<Vec<AutofillEvent>> {
        Ok(fixed().history.clone())
    }
    fn autofill_history_records(&mut self) -> Result<bool> {
        Ok(true)
    }
}

/// The operations whose answer may hold a password.
const SERVE_A_PASSWORD: [&str; 3] = ["fill_login", "fill_for_app", "reveal"];

fuzz_target!(|data: &[u8]| {
    let Some((&who, json)) = data.split_first() else {
        return;
    };
    let kind = if who % 2 == 0 {
        ClientKind::Browser
    } else {
        ClientKind::FillHelper
    };
    let mut service =
        Service::new(Vault, Box::new(MemoryAudit::default())).with_client_kind(kind);
    let op = serde_json::from_slice::<Request>(json).ok().map(|req| {
        let again = serde_json::to_vec(&req).expect("a request is JSON");
        let back: Request = serde_json::from_slice(&again).expect("its own JSON");
        assert_eq!(back, req);
        req.op()
    });
    if op == Some("client_info") {
        // The info is kept for the requests that follow it.
        service.handle(json, NOW);
        let list = format!(r#"{{"op":"list_for_origin","id":2,"ctx":"menu","origin":"{SITE}"}}"#);
        service.handle(list.as_bytes(), NOW);
        return;
    }
    let reply = service.handle(json, NOW);
    if !op.is_some_and(|op| SERVE_A_PASSWORD.contains(&op)) {
        let text = String::from_utf8_lossy(&reply);
        assert!(!text.contains(PASSWORD), "a password in {op:?}");
    }
});
