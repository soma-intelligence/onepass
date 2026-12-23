//! `fill_in_browser` (spec 2026-11-07 sections 3, 4 and 7): fills a login
//! or a card into the page the agent is on, through a [`BrowserFill`],
//! after the user's approval. Never returns a value.

use super::secrets::{push_detail, str_arg};
use super::{Call, CallResult, McpTools, Refusal, kind_name, untrusted};
use crate::browser::{BrowserError, BrowserTarget, FillKind, PageProbe};
use crate::policy::Scope;
use crate::port::{VaultInfo, VaultPort};
use crate::protocol::ClientInfo;
use onepass_core::fill_plan::origin::{self as rules, Scheme, UrlMatch, UrlParts};
use onepass_core::model::checks::{CardBrand, card_brand};
use onepass_core::model::{AgentTool, FieldValue, Item, ItemType, KeyUseAction, MatchRule};
use onepass_guard::Target;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

/// Longest tab title shown for approval, in characters.
const MAX_TAB_TITLE: usize = 150;

/// The field names `filled` may report to the agent; any other name a
/// browser gives is dropped.
/// The app target fills the expiry as two fields (`exp_month`,
/// `exp_year`), a browser as one (`expiry`).
const FILLED_NAMES: [&str; 9] = [
    "username",
    "password",
    "totp",
    "cardholder",
    "number",
    "expiry",
    "exp_month",
    "exp_year",
    "cvv",
];

fn named(code: &'static str, text: &str) -> Refusal {
    Refusal::Named {
        code,
        text: text.to_owned(),
    }
}

fn browser_refusal(e: BrowserError) -> Refusal {
    named(e.code(), e.text())
}

/// A URL as the shared matcher (`fill_plan::origin`) reads it: lowercase
/// ASCII host, the port when not the default one, the path.
type Host = UrlParts;

/// Parses `scheme://host[:port][/...]` with the core's strict parser.
/// Without `://`, `bare_is_https` reads it as `https` (items may store a
/// bare host), else it is refused. User info, non ASCII hosts (give the
/// punycode form) and malformed ports are refused.
fn parse_url(s: &str, bare_is_https: bool) -> Option<Host> {
    rules::parse_ascii(s, bare_is_https)
}

/// An `https` URL, or `not_https`; one without a usable host is invalid.
fn https_page(url: &str) -> Result<Host, Refusal> {
    let https = url
        .trim()
        .get(..8)
        .is_some_and(|h| h.eq_ignore_ascii_case("https://"));
    if !https {
        return Err(named("not_https", "the page must be served over HTTPS"));
    }
    parse_url(url, false).ok_or_else(|| Refusal::Invalid("invalid url".into()))
}

/// Whether a CDP address is a plain `ws://` one (any case): the only kind
/// a local DevTools socket has. Whether its host is local is the browser's
/// check.
fn is_ws(addr: &str) -> bool {
    addr.get(..5)
        .is_some_and(|h| h.eq_ignore_ascii_case("ws://"))
}

/// What one of the item's URLs matched on `page`, under its own rule, by
/// the matcher shared with the bridge and the system AutoFill: `Domain` the
/// registrable domain (`site:<etld1>`) or a domain sharing its credentials
/// with it (`assoc:<etld1>`), `ExactHost` the exact host (`host:<host>`),
/// `ExactUrl` the exact origin and path (`url:<origin><path>`), `Never`
/// nothing. A port written in the item URL must equal the page's. When
/// several URLs match, the narrowest wins, so a grant keyed on it never
/// widens the item's rule.
///
/// A login holding a URL on the page's own site is never an associated
/// match there: that URL rules alone (`rules::has_url_on_site`).
fn item_match(item: &Item, page: &Host) -> Option<String> {
    let own_site = rules::has_url_on_site(item, page, |u| parse_url(u, true));
    item.urls
        .iter()
        .filter_map(|u| {
            let h = parse_url(&u.url, true)?;
            let q = rules::matches(&h, u.rule, page)?;
            Some(match (u.rule, q) {
                (MatchRule::Never, _) => return None,
                (_, UrlMatch::Associated) if own_site => return None,
                (_, UrlMatch::Associated) => (0, format!("{ASSOCIATED}{}", page.site())),
                (MatchRule::Domain, _) => (1, format!("site:{}", page.site())),
                (MatchRule::ExactHost, _) => (2, format!("host:{}", page.host)),
                (MatchRule::ExactUrl, _) => (3, format!("url:{}{}", page.origin(), page.path)),
            })
        })
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, m)| m)
}

/// Prefix of an associated domain match in `item_match`.
const ASSOCIATED: &str = "assoc:";

/// The item is saved for a domain that only shares its credentials with
/// the page's, and the user never picked it on the page's host: the user is
/// asked every time and nothing is submitted. Once picked there (in the
/// extension's menu or the system's list, `Item::picked_as_associated_on`),
/// it is a login of that host like any other. An agent's own fill is no
/// such pick, and a memory of the site through another URL proves none.
fn first_use_elsewhere(item: &Item, matched: &str, host: &str) -> bool {
    matched.starts_with(ASSOCIATED) && !item.picked_as_associated_on(host)
}

/// Whether an item may be filled at all: not archived, not hidden from
/// autofill (trashed items are never listed).
fn fill_eligible(item: &Item, wanted: ItemType) -> bool {
    item.item_type == wanted && !item.archived && !item.hide_from_autofill
}

fn brand_name(b: CardBrand) -> Option<&'static str> {
    Some(match b {
        CardBrand::Visa => "Visa",
        CardBrand::Mastercard => "Mastercard",
        CardBrand::Amex => "American Express",
        CardBrand::Discover => "Discover",
        CardBrand::Jcb => "JCB",
        CardBrand::DinersClub => "Diners Club",
        CardBrand::UnionPay => "UnionPay",
        CardBrand::Maestro => "Maestro",
        CardBrand::CartesBancaires => "Cartes Bancaires",
        CardBrand::Unknown => return None,
    })
}

/// `<brand> ···· <last 4>` for the approval panel only (never the agent
/// nor the log); the item title when the number is missing.
fn card_shown(item: &Item) -> String {
    let number = match item.field("number").map(|f| &f.value) {
        Some(FieldValue::Concealed(n) | FieldValue::Password(n)) => Some(n.as_str()),
        Some(FieldValue::Text(n)) => Some(n.as_str()),
        _ => None,
    };
    let digits = Zeroizing::new(
        number
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>(),
    );
    if digits.len() < 4 {
        return item.title.clone();
    }
    let brand = number
        .and_then(|n| brand_name(card_brand(n)))
        .unwrap_or("Card");
    format!(
        "{brand} \u{b7}\u{b7}\u{b7}\u{b7} {}",
        &digits[digits.len() - 4..]
    )
}

/// The metadata of a candidate item, for `ambiguous_item`.
fn candidate(v: &VaultInfo, item: &Item) -> Value {
    let urls: Vec<&str> = item.urls.iter().map(|u| u.url.as_str()).collect();
    json!({
        "id": item.id.to_string(),
        "vault_id": v.id.to_string(),
        "vault": v.name,
        "title": item.title,
        "type": kind_name(&item.item_type),
        "urls": urls,
    })
}

impl<P: VaultPort> McpTools<P> {
    /// The live item `id` of type `wanted` in a visible vault, else
    /// `no_item` (a missing item, one out of reach, archived or hidden
    /// from autofill answer the same).
    fn fill_item_by_id(
        &mut self,
        id: &str,
        wanted: ItemType,
    ) -> Result<(VaultInfo, Item), Refusal> {
        for v in self.visible_vaults()? {
            let Ok(items) = self.live_items(v.id) else {
                continue;
            };
            if let Some(i) = items
                .into_iter()
                .find(|i| i.id.to_string().eq_ignore_ascii_case(id))
            {
                if !fill_eligible(&i, wanted) {
                    break;
                }
                return Ok((v, i));
            }
        }
        Err(named("no_item", "no such item"))
    }

    /// The only item of type `wanted` in the vaults with the `fill` scope
    /// whose title (or, for a login, a URL) contains `query` ignoring case,
    /// and, for a login, with a URL matching `page` under its rule. Several give
    /// `ambiguous_item` with their metadata, none `no_item`.
    fn fill_item_by_query(
        &mut self,
        query: &str,
        wanted: ItemType,
        page: &Host,
    ) -> Result<(VaultInfo, Item), Refusal> {
        let q = query.to_lowercase();
        let mut found = Vec::new();
        for v in self.visible_vaults()? {
            if !self.scopes(&v).contains(&Scope::Fill) {
                continue;
            }
            let Ok(items) = self.live_items(v.id) else {
                continue;
            };
            for i in items {
                if !fill_eligible(&i, wanted) {
                    continue;
                }
                let hit = match wanted {
                    ItemType::Login => {
                        (i.title.to_lowercase().contains(&q)
                            || i.urls.iter().any(|u| u.url.to_lowercase().contains(&q)))
                            && item_match(&i, page).is_some()
                    }
                    _ => i.title.to_lowercase().contains(&q),
                };
                if hit {
                    found.push((v.clone(), i));
                }
            }
        }
        if found.len() > 1 {
            let list: Vec<Value> = found.iter().map(|(v, i)| candidate(v, i)).collect();
            let text = format!(
                "several items match, use item_id: {}",
                untrusted(Value::Array(list))
            );
            return Err(Refusal::Named {
                code: "ambiguous_item",
                text,
            });
        }
        found
            .pop()
            .ok_or_else(|| named("no_item", "no item matches"))
    }

    /// `fill_in_browser {item_id | query, url, kind, submit?, target}`.
    ///
    /// Order: arguments, HTTPS, `submit` for a card, a `cdp` address that is
    /// not `ws://` (`cdp_not_local`), a locked Mac (`no_browser`), the item,
    /// the `fill` scope, the item's site (login), the audit log and the
    /// secret rate limit, the probe, the tab's site, then the approval
    /// (prompt rate limit, grant, prompt), strong
    /// authentication unless a grant covered it, the mission again, the
    /// fill, the log. Every
    /// exit after a probe that does not reach the fill cancels the probe.
    pub(super) fn fill_in_browser(
        &mut self,
        client: &ClientInfo,
        args: &Map<String, Value>,
        call: &mut Call<'_>,
    ) -> CallResult {
        let kind = match str_arg(args, "kind") {
            Some("card") => FillKind::Card,
            _ => FillKind::Login,
        };
        call.action = Some(kind.action());
        let url = str_arg(args, "url").unwrap_or_default();
        let page = https_page(url)?;
        call.destination = Some(page.origin());
        let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
        if kind == FillKind::Card && submit {
            return Err(named("submit_not_allowed", "a card is never submitted").into());
        }
        let target = match args.get("target") {
            Some(t) if t.get("cdp").is_some() => {
                BrowserTarget::Cdp(t["cdp"].as_str().unwrap_or_default().to_owned())
            }
            Some(t) if t.get("app").is_some() => BrowserTarget::App,
            _ => BrowserTarget::Chrome,
        };
        // Only a DevTools socket can be local: any other scheme (http, a
        // bare host, nothing) is refused before the item is even looked up.
        if let BrowserTarget::Cdp(addr) = &target
            && !is_ws(addr)
        {
            return Err(browser_refusal(BrowserError::CdpNotLocal).into());
        }
        // A locked Mac (agents-only session) fills nothing, in Chrome, over
        // CDP or in the frontmost app: refused before the item is looked up
        // or anyone asked.
        if let Some(b) = self.browser.as_ref() {
            b.ready().map_err(browser_refusal)?;
        }
        let wanted = match kind {
            FillKind::Login => ItemType::Login,
            FillKind::Card => ItemType::CreditCard,
        };
        let (vault, item) = match str_arg(args, "item_id") {
            Some(id) => self.fill_item_by_id(id, wanted)?,
            None => {
                self.fill_item_by_query(str_arg(args, "query").unwrap_or_default(), wanted, &page)?
            }
        };
        call.target(vault.id, item.id, None);
        if self.require(&vault, Scope::Fill).is_err() {
            return Err(named("scope_denied", "scope 'fill' not granted for this vault").into());
        }
        // Provenance, before the item's own site, any probe or any prompt:
        // a mission of this agent, an idea that did not come from a page,
        // a site the owner approved.
        self.fill_provenance(args, &page, call)?;
        if kind == FillKind::Login {
            let matched = item_match(&item, &page)
                .ok_or_else(|| named("origin_mismatch", "the item is not for this site"))?;
            if submit && first_use_elsewhere(&item, &matched, &page.host) {
                return Err(named(
                    "submit_not_allowed",
                    "a login saved for an associated site is not submitted on its first use here",
                )
                .into());
            }
        }

        // The item's agent policy, on the page the agent named (the tab is
        // checked again once probed).
        self.item_policy_gate(
            AgentTool::FillInBrowser,
            &[&item],
            None,
            Some(page.host.as_str()),
            call,
        )?;

        let client_id = self.client.client_id.clone();
        if self.browser.is_none() {
            return Err(browser_refusal(BrowserError::NoBrowser).into());
        }
        // Audit log usable and the secret rate limit, before the browser is
        // asked anything: a throttled agent cannot drive probes.
        self.admit_secret()?;
        let browser = self
            .browser
            .as_ref()
            .ok_or_else(|| browser_refusal(BrowserError::NoBrowser))?;
        let probe = browser
            .probe(&client_id, &target, url)
            .map_err(browser_refusal)?;
        let shown = match target {
            BrowserTarget::Chrome => "chrome",
            BrowserTarget::Cdp(_) => "cdp",
            BrowserTarget::App => "app",
        };
        if let Err(r) = self.fill_gate(
            client, kind, shown, submit, &page, &vault, &item, &probe, call,
        ) {
            if let Some(b) = self.browser.as_ref() {
                b.cancel(&probe);
            }
            return Err(r.into());
        }
        // The mission again, right before the fill: it may have ended
        // during the probe or the approval (closed from the Mac or the
        // phone, stop-all, suspend, revoke, replaced, expired), and a
        // remembered window shows no panel at all.
        if let Err(r) = self.fill_provenance(args, &page, call) {
            if let Some(b) = self.browser.as_ref() {
                b.cancel(&probe);
            }
            return Err(r.into());
        }
        let browser = self
            .browser
            .as_ref()
            .ok_or_else(|| browser_refusal(BrowserError::NoBrowser))?;
        // The one-time code goes only where `totp_code` would give it: the
        // `totp` scope on the vault, and a prompt with its strong gesture
        // answered for this very call (`fill_gate` ran both unless a grant
        // covered the call). `fill` alone, or a remembered window, fills
        // the login and password only.
        let with_totp = kind == FillKind::Login
            && call.decision != "remembered"
            && self.require(&vault, Scope::Totp).is_ok();
        let out = browser
            .fill(
                &client_id, &target, &probe, &item, vault.id, kind, submit, with_totp,
            )
            .map_err(browser_refusal)?;
        call.field = Some(if out.submitted { "submitted" } else { "filled" }.to_owned());
        // A fill hands out the whole login or card: no single field.
        self.note_key_use(client, vault.id, item.id, KeyUseAction::Filled, "");
        // Only the item field names of spec 3 reach the agent, once each.
        let mut filled: Vec<&str> = Vec::new();
        for name in &out.filled {
            if let Some(n) = FILLED_NAMES.iter().find(|n| **n == name.as_str())
                && !filled.contains(n)
            {
                filled.push(n);
            }
        }
        Ok(json!({"filled": filled, "submitted": out.submitted}))
    }

    /// The mission checks of `fill_in_browser` (spec 2026-12-01 section 4),
    /// in this order: `origin` or `mission_id` absent (`mission_required`),
    /// `origin: "page"` (`page_origin`), a mission that is unknown, expired,
    /// another agent's or replaced (`mission_required`), a site outside the
    /// mission (`out_of_mission`). None of them asks the user.
    fn fill_provenance(
        &mut self,
        args: &Map<String, Value>,
        page: &Host,
        call: &mut Call<'_>,
    ) -> Result<(), Refusal> {
        call.origin = match str_arg(args, "origin") {
            Some("user") => Some("user"),
            Some("page") => Some("page"),
            _ => None,
        };
        call.mission_id = str_arg(args, "mission_id").map(str::to_owned);
        let (Some(origin), Some(mission_id)) = (call.origin, call.mission_id.clone()) else {
            return Err(named(
                "mission_required",
                "call open_mission first, then pass origin and the mission_id it returns",
            ));
        };
        if origin == "page" {
            return Err(named(
                "page_origin",
                "a sign-in that a web page, an email or a document suggested is never filled",
            ));
        }
        let client_id = self.client.client_id.clone();
        let mission = self.mission_for(&client_id, &mission_id)?;
        if !mission.sites.iter().any(|s| *s == page.site()) {
            return Err(named(
                "out_of_mission",
                "this site is not part of the mission the user approved",
            ));
        }
        Ok(())
    }

    /// Everything between the probe and the fill: the tab's site, the
    /// approval and strong authentication. `browser`: the target's name
    /// (`chrome`, `cdp` or `app`).
    #[allow(clippy::too_many_arguments)]
    fn fill_gate(
        &mut self,
        client: &ClientInfo,
        kind: FillKind,
        browser: &'static str,
        submit: bool,
        page: &Host,
        vault: &VaultInfo,
        item: &Item,
        probe: &PageProbe,
        call: &mut Call<'_>,
    ) -> Result<(), Refusal> {
        let site = page.site();
        let site = site.as_str();
        let mut tab = parse_url(&probe.origin, false)
            .filter(|h| h.scheme == Scheme::Https && h.site() == site)
            .ok_or_else(|| browser_refusal(BrowserError::TabMismatch))?;
        // The browser reports an origin: the path is the one the agent
        // named, and only for that very origin (else none, which no
        // `ExactUrl` item matches).
        tab.path = if tab.same_origin(page) {
            page.path.clone()
        } else {
            String::new()
        };
        // A login's tab must satisfy the item's own rule too; the grant is
        // keyed on what it matched, never wider than that rule.
        let matched = match kind {
            FillKind::Login => Some(
                item_match(item, &tab).ok_or_else(|| browser_refusal(BrowserError::TabMismatch))?,
            ),
            FillKind::Card => None,
        };
        call.destination = Some(tab.origin());
        self.item_policy_gate(
            AgentTool::FillInBrowser,
            &[item],
            None,
            Some(tab.host.as_str()),
            call,
        )?;
        let action = kind.action();
        let mut details = Vec::new();
        push_detail(&mut details, "site", site);
        // Spec 6.4: a page reached over CDP, or the frontmost app's page,
        // says so first. The app target then names the app, and the page
        // title follows (spec 2026-12-01 5.1 step 7).
        if browser != "chrome" {
            push_detail(&mut details, "browser", browser);
        }
        if let Some(app) = probe.app_name.as_deref() {
            let app: String = app.chars().take(MAX_TAB_TITLE).collect();
            push_detail(&mut details, "app", &app);
        }
        match kind {
            FillKind::Login => {
                let title: String = probe.tab_title.chars().take(MAX_TAB_TITLE).collect();
                push_detail(&mut details, "tab", &title);
            }
            FillKind::Card => push_detail(&mut details, "card", &card_shown(item)),
        }
        // The user's request the mission quoted, when this process holds
        // it (memory only: a mission opened by another server shows none).
        if let Some(text) = call.mission_id.as_deref().and_then(|id| {
            self.missions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .request_text(id)
                .map(str::to_owned)
        }) {
            push_detail(&mut details, "request", &format!("\"{text}\""));
        }
        let targets = vec![Target {
            vault: vault.name.clone(),
            item: item.title.clone(),
            field: None,
        }];
        // An associated site's login is the user's choice each time until
        // it was used on this site once: no remembered window before that.
        let first_use = matched
            .as_deref()
            .is_some_and(|m| first_use_elsewhere(item, m, &tab.host));
        if first_use && submit {
            return Err(named(
                "submit_not_allowed",
                "a login saved for an associated site is not submitted on its first use here",
            ));
        }
        let remember = kind == FillKind::Login && !item.reprompt && !first_use;
        // The grant also names the browser: a window opened for the
        // extension never covers a page driven over CDP or the frontmost
        // app's page, nor the reverse.
        let key = json!([item.id.to_string(), matched, browser]).to_string();
        self.approve_admitted(
            client,
            action,
            details,
            targets,
            remember,
            Some(key),
            Some(vault.id),
            call,
        )
        .map_err(|r| match r {
            Refusal::Denied => named("denied", "denied by the user"),
            other => other,
        })?;
        if call.decision != "remembered" {
            let shown = format!("{} / {} on {site}", vault.name, item.title);
            let on = call.approved_on.clone();
            // Spec 3: a result or a named error. A failed or cancelled
            // strong gesture is the user not approving.
            self.strong_auth_for(action, &shown, on.as_deref())
                .map_err(|r| match r {
                    Refusal::StrongAuthFailed => named("denied", "strong authentication failed"),
                    other => other,
                })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{McpTools, Refusal};
    use super::{https_page, parse_url};
    use crate::browser::{
        BrowserError, BrowserFill, BrowserTarget, FillKind, FillOutcome, PageProbe,
    };
    use crate::guards::{ClientContext, McpGuards, mcp_client_record};
    use crate::policy::{ClientScopes, Narrowing, Policy, Scope};
    use crate::port::{PortError, VaultInfo, VaultPort};
    use crate::protocol::{ClientInfo, ToolHost, ToolOutcome};
    use onepass_core::Id;
    use onepass_core::model::{FieldValue, Item, ItemType, ItemUrl, MatchRule, new_item};
    use onepass_core::reference::SecretRef;
    use onepass_guard::testing::{FakeClock, ScriptedApprover, dev_strong};
    use onepass_guard::{
        AuditEntry, AuditSink, ClientRegistry, Decision, GrantStore, GuardError, Limits,
        LocalSigner, Throttle,
    };
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use zeroize::Zeroizing;

    const PASSWORD: &str = "hunter2-correct-horse";
    const CARD_NUMBER: &str = "4111111111111111";
    const REQUEST_ID: u64 = 9_876_543_210;

    struct TestSigner;

    impl LocalSigner for TestSigner {
        fn sign(&self, domain: &[u8], msg: &[u8]) -> Result<Vec<u8>, GuardError> {
            let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[7; 32]);
            let input = [domain, b"\0", msg].concat();
            Ok(aws_lc_rs::hmac::sign(&key, &input).as_ref().to_vec())
        }
        fn verify(&self, domain: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GuardError> {
            let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[7; 32]);
            let input = [domain, b"\0", msg].concat();
            aws_lc_rs::hmac::verify(&key, &input, sig).map_err(|_| GuardError::Signature)
        }
    }

    #[derive(Default)]
    struct FakePort {
        vaults: Vec<VaultInfo>,
        items: BTreeMap<Id, Vec<Item>>,
    }

    impl VaultPort for FakePort {
        fn vaults(&mut self) -> Result<Vec<VaultInfo>, PortError> {
            Ok(self.vaults.clone())
        }
        fn items(&mut self, vault_id: Id) -> Result<Vec<Item>, PortError> {
            self.items
                .get(&vault_id)
                .cloned()
                .ok_or(PortError::NotFound)
        }
        fn resolve(&mut self, _r: &SecretRef) -> Result<Zeroizing<String>, PortError> {
            Err(PortError::Other("fill never resolves".into()))
        }
        fn save_item(&mut self, _vault_id: Id, _item: Item) -> Result<(), PortError> {
            Err(PortError::Other("read only".into()))
        }
    }

    /// What the fake browser saw.
    #[derive(Default)]
    struct BrowserLog {
        probes: Vec<String>,
        /// The target of each probe, in order.
        targets: Vec<BrowserTarget>,
        fills: Vec<(Id, FillKind, bool, String)>,
        /// `with_totp` of each fill, in order.
        totp: Vec<bool>,
        cancels: Vec<u64>,
    }

    /// A browser whose active tab is on `origin`, titled `title`.
    struct FakeBrowser {
        origin: String,
        title: String,
        probe_error: Option<BrowserError>,
        fill_error: Option<BrowserError>,
        log: Arc<Mutex<BrowserLog>>,
        /// What the fill reports instead of the kind's default names.
        filled: Option<Vec<String>>,
        locked: bool,
        /// The app's name the probe reports (the app target).
        app_name: Option<String>,
        /// Run during each probe, before it answers: what happens on the
        /// Mac or the phone while the agent waits.
        on_probe: Option<Box<dyn Fn() + Send>>,
    }

    impl BrowserFill for FakeBrowser {
        fn ready(&self) -> Result<(), BrowserError> {
            if self.locked {
                return Err(BrowserError::MacLocked);
            }
            Ok(())
        }

        fn probe(
            &self,
            _client_id: &str,
            target: &BrowserTarget,
            url: &str,
        ) -> Result<PageProbe, BrowserError> {
            let mut log = self.log.lock().unwrap();
            log.probes.push(url.to_owned());
            log.targets.push(target.clone());
            drop(log);
            if let Some(hook) = &self.on_probe {
                hook();
            }
            if let Some(e) = self.probe_error {
                return Err(e);
            }
            Ok(PageProbe {
                tab_title: self.title.clone(),
                app_name: self.app_name.clone(),
                origin: self.origin.clone(),
                handle: "doc-1".into(),
                request_id: REQUEST_ID,
            })
        }

        fn fill(
            &self,
            _client_id: &str,
            _target: &BrowserTarget,
            probe: &PageProbe,
            item: &Item,
            _vault_id: Id,
            kind: FillKind,
            submit: bool,
            with_totp: bool,
        ) -> Result<FillOutcome, BrowserError> {
            let mut log = self.log.lock().unwrap();
            log.fills
                .push((item.id, kind, submit, probe.handle.clone()));
            log.totp.push(with_totp);
            drop(log);
            if let Some(e) = self.fill_error {
                return Err(e);
            }
            let filled = self.filled.clone().unwrap_or_else(|| match kind {
                FillKind::Login => vec!["username".into(), "password".into()],
                FillKind::Card => vec!["number".into(), "expiry".into(), "cvv".into()],
            });
            Ok(FillOutcome {
                filled,
                submitted: submit,
            })
        }

        fn cancel(&self, probe: &PageProbe) {
            self.log.lock().unwrap().cancels.push(probe.request_id);
        }
    }

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<AuditEntry>>>);

    impl AuditSink for Sink {
        fn record(&mut self, e: &AuditEntry) -> Result<(), GuardError> {
            self.0.lock().unwrap().push(e.clone());
            Ok(())
        }
    }

    struct Fx {
        tools: McpTools<FakePort>,
        agents: VaultInfo,
        other: VaultInfo,
        github: Item,
        card: Item,
        approver: Arc<ScriptedApprover>,
        audit: Sink,
        log: Arc<Mutex<BrowserLog>>,
        clock: Arc<FakeClock>,
        /// A mission of the test agent that covers every site the tests use.
        mission_id: String,
        _dir: tempfile::TempDir,
    }

    fn client() -> ClientInfo {
        ClientInfo {
            name: "agent".into(),
            version: "1".into(),
        }
    }

    fn login(vault: Id, title: &str, url: &str) -> Item {
        let mut i = new_item(ItemType::Login, vault, title);
        if let Some(f) = i.field_mut("username") {
            f.value = FieldValue::Text("octocat".into());
        }
        if let Some(f) = i.field_mut("password") {
            f.value = FieldValue::Password(Zeroizing::new(PASSWORD.into()));
        }
        i.urls.push(ItemUrl {
            label: "website".into(),
            url: url.into(),
            rule: MatchRule::Domain,
            primary: true,
        });
        i
    }

    /// Vault `Agents` with the fill scope (a GitHub login, a Visa card) and
    /// vault `Other` without it (a second GitHub login). The browser's tab
    /// is on `https://github.com`, the approver answers with `answers`.
    fn fx(answers: Vec<Decision>) -> Fx {
        let vault = |name: &str| VaultInfo {
            id: Id::new(),
            name: name.into(),
            mcp_access: true,
        };
        let agents = vault("Agents");
        let other = vault("Other");
        let github = login(agents.id, "GitHub", "https://github.com/login");
        let mut card = new_item(ItemType::CreditCard, agents.id, "Visa perso");
        if let Some(f) = card.field_mut("number") {
            f.value = FieldValue::Concealed(Zeroizing::new(CARD_NUMBER.into()));
        }
        let other_github = login(other.id, "GitHub work", "https://github.com");
        let mut items = BTreeMap::new();
        items.insert(agents.id, vec![github.clone(), card.clone()]);
        items.insert(other.id, vec![other_github]);
        let vaults = vec![agents.clone(), other.clone()];

        let ctx = ClientContext {
            client_id: "team:T:agent".into(),
            label: "Agent".into(),
            signed: true,
            hardened: None,
        };
        let scopes: ClientScopes = vaults
            .iter()
            .map(|v| (v.id.to_string(), Scope::ALL.into_iter().collect()))
            .collect();
        let mut reg = ClientRegistry::empty("acct");
        reg.clients
            .push(mcp_client_record(&ctx, Value::Null, &scopes, 1));
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(1_000_000));
        let mut g = McpGuards::new(
            ctx,
            Box::new(move || Ok(reg.clone())),
            Arc::new(Mutex::new(GrantStore::open(
                dir.path().join("grants.json"),
                "acct",
            ))),
            Arc::new(Mutex::new(onepass_guard::missions::MissionStore::open(
                dir.path().join("missions.json"),
                "acct",
            ))),
            Box::new(TestSigner),
            Arc::new(dev_strong(true)),
            clock.clone(),
        );
        g.throttle = Throttle::new(Limits {
            prompts_per_min: 1000,
            secret_per_min: 1000,
            denials_before_cooldown: 1000,
            cooldown: Duration::from_secs(1),
        });
        g.prompt_wait = Duration::from_secs(1);
        let mut policy = Policy::default_for("acct");
        policy
            .vaults
            .insert(agents.id.to_string(), Scope::ALL.into_iter().collect());
        policy.vaults.insert(
            other.id.to_string(),
            BTreeSet::from([Scope::Metadata, Scope::Use]),
        );
        let approver = Arc::new(ScriptedApprover::new(answers));
        let audit = Sink::default();
        let log = Arc::new(Mutex::new(BrowserLog::default()));
        let tools = McpTools::new(
            FakePort { vaults, items },
            policy,
            Narrowing::default(),
            approver.clone(),
            Box::new(audit.clone()),
            None,
            g,
        )
        .with_browser(Box::new(FakeBrowser {
            origin: "https://github.com".into(),
            title: "Sign in to GitHub".into(),
            probe_error: None,
            fill_error: None,
            log: log.clone(),
            filled: None,
            locked: false,
            app_name: None,
            on_probe: None,
        }));
        let mission_id = open_mission_for(&tools, "team:T:agent", MISSION_SITES);
        Fx {
            tools,
            agents,
            other,
            github,
            card,
            approver,
            audit,
            log,
            clock,
            mission_id,
            _dir: dir,
        }
    }

    /// Every site the tests below fill.
    const MISSION_SITES: &[&str] = &[
        "github.com",
        "example.com",
        "evil.test",
        "shop.test",
        "hosting.com",
        "a2hosting.com",
        "dpgmedia.nl",
        "ad.nl",
    ];

    /// Opens a day-long mission for `client_id`, as an approved
    /// `open_mission` would, and gives its id.
    fn open_mission_for(tools: &McpTools<FakePort>, client_id: &str, sites: &[&str]) -> String {
        tools
            .missions
            .lock()
            .unwrap()
            .open_mission(
                &*tools.grants_signer,
                client_id,
                sites.iter().map(|s| (*s).to_owned()).collect(),
                "request",
                Duration::from_secs(86_400),
                "mac",
                1_000_000,
            )
            .unwrap()
            .0
            .id
    }

    impl Fx {
        /// A `fill_in_browser` call: unless `args` bring their own, the
        /// provenance of a user's request under the fixture's mission.
        fn call(&mut self, args: Value) -> ToolOutcome {
            let mut args = args;
            let map = args.as_object_mut().unwrap();
            map.entry("origin").or_insert(json!("user"));
            map.entry("mission_id").or_insert(json!(self.mission_id));
            self.call_raw(args)
        }

        /// A `fill_in_browser` call exactly as given.
        fn call_raw(&mut self, args: Value) -> ToolOutcome {
            self.tools
                .call(&client(), "fill_in_browser", args.as_object().unwrap())
        }

        fn set_browser(&mut self, origin: &str, probe_error: Option<BrowserError>) {
            self.set_browser_full(origin, probe_error, None);
        }

        fn set_browser_full(
            &mut self,
            origin: &str,
            probe_error: Option<BrowserError>,
            fill_error: Option<BrowserError>,
        ) {
            self.tools.browser = Some(Box::new(FakeBrowser {
                origin: origin.into(),
                title: "Sign in to GitHub".into(),
                probe_error,
                fill_error,
                log: self.log.clone(),
                filled: None,
                locked: false,
                app_name: None,
                on_probe: None,
            }));
        }

        fn entries(&self) -> Vec<AuditEntry> {
            self.audit.0.lock().unwrap().clone()
        }
    }

    fn chrome() -> Value {
        json!({"browser": "chrome"})
    }

    fn login_args(item: &Item) -> Value {
        json!({"item_id": item.id.to_string(), "url": "https://github.com/login", "kind": "login", "target": chrome()})
    }

    fn card_args(item: &Item, url: &str) -> Value {
        json!({"item_id": item.id.to_string(), "url": url, "kind": "card", "target": chrome()})
    }

    /// The refusal text, which starts with the error name.
    fn refused(out: ToolOutcome) -> String {
        match out {
            ToolOutcome::Refused(m) => m,
            ToolOutcome::Ok(v) => panic!("not refused: {v}"),
            ToolOutcome::InvalidParams(m) => panic!("invalid params: {m}"),
        }
    }

    fn code(out: ToolOutcome) -> String {
        let m = refused(out);
        m.split(':').next().unwrap_or_default().to_owned()
    }

    fn ok(out: ToolOutcome) -> Value {
        match out {
            ToolOutcome::Ok(v) => v,
            ToolOutcome::Refused(m) => panic!("refused: {m}"),
            ToolOutcome::InvalidParams(m) => panic!("invalid params: {m}"),
        }
    }

    /// Sets the agent policy of the GitHub login of `Agents`.
    fn set_github_policy(f: &mut Fx, p: onepass_core::model::AgentPolicy) {
        let (vault, id) = (f.agents.id, f.github.id);
        for i in f.tools.port_mut().items.get_mut(&vault).unwrap() {
            if i.id == id {
                i.agent_policy = onepass_core::model::AgentPolicySlot::Set(p.clone());
            }
        }
    }

    #[test]
    fn the_item_policy_binds_the_site_and_the_tool() {
        use onepass_core::model::{AgentPolicy, AgentTool};
        let mut f = fx(vec![Decision::AllowOnce]);
        set_github_policy(
            &mut f,
            AgentPolicy {
                hosts: vec!["gitlab.com".into()],
                ..AgentPolicy::default()
            },
        );
        let m = refused(f.call(login_args(&f.github.clone())));
        assert_eq!(m, "agent_policy: host by the item's agent policy");
        set_github_policy(
            &mut f,
            AgentPolicy {
                tools: vec![AgentTool::RevealSecret],
                ..AgentPolicy::default()
            },
        );
        let m = refused(f.call(login_args(&f.github.clone())));
        assert!(m.starts_with("agent_policy: tool"), "{m}");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
        set_github_policy(
            &mut f,
            AgentPolicy {
                hosts: vec!["github.com".into()],
                tools: vec![AgentTool::FillInBrowser],
                ..AgentPolicy::default()
            },
        );
        ok(f.call(login_args(&f.github.clone())));
        assert_eq!(f.approver.calls().len(), 1);
    }

    #[test]
    fn urls_give_their_site_and_origin() {
        let h = parse_url("https://Accounts.Example.co.uk:443/x?y#z", false).unwrap();
        assert_eq!(h.site(), "example.co.uk");
        assert_eq!(h.origin(), "https://accounts.example.co.uk");
        let h = parse_url("https://app.example.com.:8443", false).unwrap();
        assert_eq!(h.origin(), "https://app.example.com:8443");
        assert_eq!(
            parse_url("github.com/login", true).unwrap().site(),
            "github.com"
        );
        assert!(parse_url("github.com/login", false).is_none());
        assert_eq!(
            parse_url("https://10.0.0.1/a", false).unwrap().site(),
            "10.0.0.1"
        );
        assert_eq!(
            parse_url("https://[::1]:9/", false).unwrap().origin(),
            "https://[::1]:9"
        );
        for bad in [
            "https://user@github.com",
            "https://github.com:99999",
            "https://github.com:x",
            "https://",
            "https://exämple.com",
            "ftp://github.com",
            "https://[::1]x",
        ] {
            assert!(parse_url(bad, false).is_none(), "{bad}");
        }
        assert!(https_page("HTTPS://github.com").is_ok());
        assert!(matches!(https_page("https://"), Err(Refusal::Invalid(_))));
    }

    #[test]
    fn http_url_is_not_https() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut args = login_args(&f.github.clone());
        args["url"] = json!("http://github.com/login");
        assert_eq!(code(f.call(args)), "not_https");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn card_with_submit_is_refused_before_any_prompt() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut args = card_args(&f.card.clone(), "https://github.com/checkout");
        args["submit"] = json!(true);
        assert_eq!(code(f.call(args)), "submit_not_allowed");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn vault_without_fill_scope_is_scope_denied() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let other = f.tools.port.items[&f.other.id][0].clone();
        assert_eq!(code(f.call(login_args(&other))), "scope_denied");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
        // A query never sees items of vaults without the fill scope: only
        // the Agents login matches.
        let out = f.call(json!({"query": "github", "url": "https://github.com/login", "kind": "login", "target": chrome()}));
        ok(out);
        let fills = &f.log.lock().unwrap().fills;
        assert_eq!(fills[0].0, f.github.id);
    }

    #[test]
    fn item_for_other_site_is_origin_mismatch_without_prompt() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut args = login_args(&f.github.clone());
        args["url"] = json!("https://github.com.evil.test/login");
        assert_eq!(code(f.call(args)), "origin_mismatch");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn ambiguous_query_lists_candidates_and_fills_nothing() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let second = login(f.agents.id, "GitHub bot", "https://gist.github.com");
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(second.clone());
        let out = f.call(json!({"query": "github", "url": "https://github.com/login", "kind": "login", "target": chrome()}));
        let m = refused(out);
        assert!(m.starts_with("ambiguous_item: "), "{m}");
        assert!(m.contains(&f.github.id.to_string()), "{m}");
        assert!(m.contains(&second.id.to_string()), "{m}");
        assert!(!m.contains(PASSWORD) && !m.contains("octocat"), "{m}");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
        // No match at all.
        let out = f.call(json!({"query": "gitlab", "url": "https://github.com/login", "kind": "login", "target": chrome()}));
        assert_eq!(code(out), "no_item");
        // A card query: by title, exactly one.
        let out = f.call(json!({"query": "visa", "url": "https://shop.test/pay", "kind": "card", "target": chrome()}));
        assert_eq!(code(out), "tab_mismatch");
    }

    #[test]
    fn tab_on_other_site_is_tab_mismatch_without_prompt() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.set_browser("https://evil.test", None);
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "tab_mismatch");
        assert!(f.approver.calls().is_empty());
        let log = f.log.lock().unwrap();
        assert_eq!(log.probes.len(), 1);
        assert!(log.fills.is_empty());
        assert_eq!(log.cancels, vec![REQUEST_ID]);
    }

    #[test]
    fn denied_fill_cancels_the_probe() {
        let mut f = fx(vec![Decision::Deny]);
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "denied");
        let log = f.log.lock().unwrap();
        assert!(log.fills.is_empty());
        assert_eq!(log.cancels, vec![REQUEST_ID]);
    }

    #[test]
    fn login_fill_prompts_then_remembers_for_the_chosen_window() {
        let mut f = fx(vec![
            Decision::AllowFor(Duration::from_secs(300)),
            Decision::AllowOnce,
        ]);
        let args = login_args(&f.github.clone());
        let out = ok(f.call(args.clone()));
        assert_eq!(
            out,
            json!({"filled": ["username", "password"], "submitted": false})
        );
        let calls = f.approver.calls();
        assert_eq!(calls.len(), 1);
        let req = &calls[0];
        assert_eq!(req.action, "fill_login");
        assert!(req.remember_allowed);
        assert!(req.strong_required);
        assert_eq!(
            req.details,
            vec![
                ("site".to_owned(), "github.com".to_owned()),
                ("tab".to_owned(), "Sign in to GitHub".to_owned()),
                ("request".to_owned(), "\"request\"".to_owned()),
            ]
        );
        // Within the window: no prompt.
        ok(f.call(args.clone()));
        assert_eq!(f.approver.calls().len(), 1);
        assert_eq!(f.entries()[1].decision, "remembered");
        // After it: asked again.
        f.clock.advance(Duration::from_secs(301));
        ok(f.call(args));
        assert_eq!(f.approver.calls().len(), 2);
        assert_eq!(f.log.lock().unwrap().fills.len(), 3);
        assert!(f.log.lock().unwrap().cancels.is_empty());
    }

    /// A login fill writes the one-time code under the rules of
    /// `totp_code`: the `totp` scope on the vault, and an approval with its
    /// strong gesture on this very call. A remembered window, or `fill`
    /// alone, fills the login and password only.
    #[test]
    fn login_fill_writes_the_code_only_with_totp_scope_and_a_fresh_gesture() {
        let mut f = fx(vec![
            Decision::AllowFor(Duration::from_secs(300)),
            Decision::AllowOnce,
        ]);
        let args = login_args(&f.github.clone());
        ok(f.call(args.clone()));
        // Within the window: no prompt, so no code.
        ok(f.call(args.clone()));
        assert_eq!(f.entries()[1].decision, "remembered");
        // Asked again, but the vault no longer grants `totp`.
        let no_totp: BTreeSet<Scope> = Scope::ALL
            .into_iter()
            .filter(|s| *s != Scope::Totp)
            .collect();
        f.tools
            .policy
            .vaults
            .insert(f.agents.id.to_string(), no_totp);
        f.clock.advance(Duration::from_secs(301));
        ok(f.call(args));
        assert_eq!(f.approver.calls().len(), 2);
        assert_eq!(f.log.lock().unwrap().totp, vec![true, false, false]);
    }

    /// A card never carries a one-time code.
    #[test]
    fn card_fill_never_asks_for_a_code() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.set_browser("https://shop.test", None);
        ok(f.call(card_args(&f.card.clone(), "https://shop.test/pay")));
        assert_eq!(f.log.lock().unwrap().totp, vec![false]);
    }

    #[test]
    fn card_fill_prompts_every_time() {
        let mut f = fx(vec![
            Decision::AllowFor(Duration::from_secs(300)),
            Decision::AllowFor(Duration::from_secs(300)),
        ]);
        f.set_browser("https://shop.test", None);
        let args = card_args(&f.card.clone(), "https://shop.test/pay");
        ok(f.call(args.clone()));
        ok(f.call(args));
        let calls = f.approver.calls();
        assert_eq!(calls.len(), 2);
        for req in &calls {
            assert_eq!(req.action, "fill_card");
            assert!(!req.remember_allowed);
            assert!(req.strong_required);
            assert_eq!(
                req.details,
                vec![
                    ("site".to_owned(), "shop.test".to_owned()),
                    (
                        "card".to_owned(),
                        "Visa \u{b7}\u{b7}\u{b7}\u{b7} 1111".to_owned()
                    ),
                    ("request".to_owned(), "\"request\"".to_owned()),
                ]
            );
        }
        let fills = &f.log.lock().unwrap().fills;
        assert_eq!(fills.len(), 2);
        assert_eq!(fills[0].1, FillKind::Card);
        assert!(!fills[0].2);
    }

    #[test]
    fn response_never_contains_a_value() {
        let mut f = fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        let mut args = login_args(&f.github.clone());
        args["submit"] = json!(true);
        let out = ok(f.call(args)).to_string();
        assert!(!out.contains(PASSWORD) && !out.contains("octocat"), "{out}");
        assert!(
            !out.contains(&REQUEST_ID.to_string()) && !out.contains("doc-1"),
            "{out}"
        );
        assert_eq!(
            out,
            json!({"filled": ["username", "password"], "submitted": true}).to_string()
        );
        f.set_browser("https://shop.test", None);
        let out = ok(f.call(card_args(&f.card.clone(), "https://shop.test/pay"))).to_string();
        assert!(!out.contains(CARD_NUMBER) && !out.contains("1111"), "{out}");
        for e in f.entries() {
            let s = serde_json::to_string(&e).unwrap();
            assert!(!s.contains(PASSWORD) && !s.contains(CARD_NUMBER), "{s}");
        }
    }

    #[test]
    fn each_fill_writes_one_audit_entry_with_origin_only() {
        let mut f = fx(vec![Decision::AllowOnce]);
        ok(f.call(login_args(&f.github.clone())));
        let entries = f.entries();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.action, "fill_login");
        assert_eq!(e.outcome, "ok");
        assert_eq!(e.decision, "once");
        assert_eq!(e.vault_id, Some(f.agents.id.to_string()));
        assert_eq!(e.item_id, Some(f.github.id.to_string()));
        assert_eq!(e.destination.as_deref(), Some("https://github.com"));
        let s = serde_json::to_string(e).unwrap();
        assert!(
            !s.contains("Sign in") && !s.contains("/login") && !s.contains(&REQUEST_ID.to_string()),
            "{s}"
        );
        // A refusal writes one entry too, with the origin of the url.
        let mut args = login_args(&f.github.clone());
        args["url"] = json!("https://evil.test/a/b?c=d");
        assert_eq!(code(f.call(args)), "origin_mismatch");
        let entries = f.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].outcome, "origin_mismatch");
        assert_eq!(entries[1].destination.as_deref(), Some("https://evil.test"));
    }

    /// No prompt, no probe, one audit entry with this outcome.
    fn assert_refused_cold(f: &Fx, outcome: &str) {
        assert!(f.approver.calls().is_empty(), "a panel was shown");
        assert!(
            f.log.lock().unwrap().probes.is_empty(),
            "the browser was probed"
        );
        let entries = f.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].outcome, outcome);
        assert_eq!(entries[0].action, "fill_login");
    }

    #[test]
    fn fill_without_mission_is_mission_required() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut args = login_args(&f.github.clone());
        // Neither field, then each alone.
        let m = refused(f.call_raw(args.clone()));
        assert!(m.starts_with("mission_required: "), "{m}");
        assert!(m.contains("open_mission"), "{m}");
        assert_refused_cold(&f, onepass_guard::OUTCOME_MISSION_REQUIRED);
        args["origin"] = json!("user");
        assert_eq!(code(f.call_raw(args.clone())), "mission_required");
        args["mission_id"] = json!(f.mission_id);
        args["origin"] = Value::Null;
        args.as_object_mut().unwrap().remove("origin");
        assert_eq!(code(f.call_raw(args)), "mission_required");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn page_origin_refused_without_prompt() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut args = login_args(&f.github.clone());
        args["origin"] = json!("page");
        let m = refused(f.call(args));
        assert!(m.starts_with("page_origin: "), "{m}");
        assert_refused_cold(&f, onepass_guard::OUTCOME_PAGE_ORIGIN);
        assert_eq!(f.entries()[0].origin.as_deref(), Some("page"));
    }

    #[test]
    fn out_of_mission_refused_without_prompt() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let id = open_mission_for(&f.tools, "team:T:agent", &["github.com"]);
        let mut args = login_args(&f.github.clone());
        args["url"] = json!("https://evil.example/login");
        args["mission_id"] = json!(id);
        let m = refused(f.call(args));
        assert!(m.starts_with("out_of_mission: "), "{m}");
        assert_refused_cold(&f, onepass_guard::OUTCOME_OUT_OF_MISSION);
        // A sibling subdomain of a mission site is the same registrable
        // domain: the mission check lets it through.
        let mut args = login_args(&f.github.clone());
        args["url"] = json!("https://gist.github.com/login");
        args["mission_id"] = json!(id);
        if let ToolOutcome::Refused(m) = f.call(args) {
            assert!(!m.starts_with("out_of_mission"), "{m}");
        }
    }

    #[test]
    fn replaced_mission_id_is_mission_required() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let old = f.mission_id.clone();
        let newer = open_mission_for(&f.tools, "team:T:agent", &["github.com"]);
        let mut args = login_args(&f.github.clone());
        args["mission_id"] = json!(old);
        assert_eq!(code(f.call(args)), "mission_required");
        assert_refused_cold(&f, onepass_guard::OUTCOME_MISSION_REQUIRED);
        let mut args = login_args(&f.github.clone());
        args["mission_id"] = json!(newer);
        ok(f.call(args));
    }

    #[test]
    fn other_clients_mission_is_mission_required() {
        let mut f = fx(vec![Decision::AllowOnce]);
        let theirs = open_mission_for(&f.tools, "team:T:other", &["github.com"]);
        let mut args = login_args(&f.github.clone());
        args["mission_id"] = json!(theirs);
        assert_eq!(code(f.call(args)), "mission_required");
        assert_refused_cold(&f, onepass_guard::OUTCOME_MISSION_REQUIRED);
        // Nor an invented id.
        let mut args = login_args(&f.github.clone());
        args["mission_id"] = json!("ffffffffffffffff");
        assert_eq!(code(f.call(args)), "mission_required");
    }

    #[test]
    fn in_mission_fill_logs_origin_and_mission() {
        let mut f = fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        ok(f.call(login_args(&f.github.clone())));
        f.set_browser("https://shop.test", None);
        ok(f.call(card_args(&f.card.clone(), "https://shop.test/pay")));
        let entries = f.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "fill_login");
        assert_eq!(entries[1].action, "fill_card");
        for e in &entries {
            assert_eq!(e.origin.as_deref(), Some("user"));
            assert_eq!(e.mission_id.as_deref(), Some(f.mission_id.as_str()));
        }
    }

    #[test]
    fn browser_timeout_is_reported_as_timeout() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.set_browser("https://github.com", Some(BrowserError::Timeout));
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "timeout");
        assert!(f.approver.calls().is_empty());
        // A timeout while filling, after approval: no cancel, the fill
        // consumed the probe.
        let mut f = fx(vec![Decision::AllowOnce]);
        f.set_browser_full("https://github.com", None, Some(BrowserError::Timeout));
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "timeout");
        assert!(f.log.lock().unwrap().cancels.is_empty());
    }

    #[test]
    fn browser_errors_have_their_names() {
        for (e, name) in [
            (BrowserError::NoBrowser, "no_browser"),
            (BrowserError::Timeout, "timeout"),
            (BrowserError::TabMismatch, "tab_mismatch"),
            (BrowserError::OriginMismatch, "origin_mismatch"),
            (BrowserError::CrossSiteFrame, "cross_site_frame"),
            (BrowserError::NoFields, "no_fields"),
            (BrowserError::CdpNotLocal, "cdp_not_local"),
        ] {
            let mut f = fx(vec![Decision::AllowOnce]);
            f.set_browser("https://github.com", Some(e));
            assert_eq!(code(f.call(login_args(&f.github.clone()))), name);
        }
        let mut f = fx(vec![]);
        f.tools.browser = None;
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "no_browser");
        assert_eq!(
            Refusal::Named {
                code: "denied",
                text: "x".into()
            }
            .outcome(),
            "denied"
        );
    }

    /// A login for `https://app.example.com` only (rule `ExactHost`), and
    /// one with two exact hosts.
    fn exact_host_fx(answers: Vec<Decision>) -> (Fx, Item) {
        let mut f = fx(answers);
        let mut item = login(f.agents.id, "Example app", "https://app.example.com");
        item.urls[0].rule = MatchRule::ExactHost;
        item.urls.push(ItemUrl {
            label: "sso".into(),
            url: "https://sso.example.com".into(),
            rule: MatchRule::ExactHost,
            primary: false,
        });
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(item.clone());
        (f, item)
    }

    fn exact_args(item: &Item, url: &str) -> Value {
        json!({"item_id": item.id.to_string(), "url": url, "kind": "login", "target": chrome()})
    }

    #[test]
    fn exact_host_item_refuses_sibling_subdomain() {
        let (mut f, item) = exact_host_fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        // The agent names a sibling host: refused before any probe.
        f.set_browser("https://www.example.com", None);
        assert_eq!(
            code(f.call(exact_args(&item, "https://www.example.com/login"))),
            "origin_mismatch"
        );
        assert!(f.log.lock().unwrap().probes.is_empty());
        // The agent names the right host but the tab is on a sibling.
        assert_eq!(
            code(f.call(exact_args(&item, "https://app.example.com/login"))),
            "tab_mismatch"
        );
        assert!(f.approver.calls().is_empty());
        assert_eq!(f.log.lock().unwrap().cancels, vec![REQUEST_ID]);
        // The exact host fills.
        f.set_browser("https://app.example.com", None);
        ok(f.call(exact_args(&item, "https://app.example.com/login")));
        // An ExactUrl item is held to its origin, port included.
        let mut f = fx(vec![Decision::AllowOnce]);
        let mut pinned = login(f.agents.id, "Pinned", "https://app.example.com:8443/login");
        pinned.urls[0].rule = MatchRule::ExactUrl;
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(pinned.clone());
        assert_eq!(
            code(f.call(exact_args(&pinned, "https://app.example.com/login"))),
            "origin_mismatch"
        );
    }

    /// `ExactUrl` is the origin and the path: the page the agent names
    /// must be the item's, on the tab's very origin.
    #[test]
    fn exact_url_item_is_held_to_its_path() {
        let mut f = fx(vec![Decision::AllowFor(Duration::from_secs(300)); 4]);
        let mut pinned = login(f.agents.id, "Pinned", "https://app.example.com/login");
        pinned.urls[0].rule = MatchRule::ExactUrl;
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(pinned.clone());
        f.set_browser("https://app.example.com", None);
        // Another page of the same origin: refused before any probe.
        assert_eq!(
            code(f.call(exact_args(&pinned, "https://app.example.com/account"))),
            "origin_mismatch"
        );
        assert_eq!(
            code(f.call(exact_args(&pinned, "https://app.example.com"))),
            "origin_mismatch"
        );
        assert!(f.log.lock().unwrap().probes.is_empty());
        // Its own page, query aside.
        ok(f.call(exact_args(&pinned, "https://app.example.com/login?next=/")));
        // The tab is on another origin of the site than the page named:
        // its path is unknown, nothing matches.
        let mut wide = login(f.agents.id, "Wide", "https://example.com/login");
        wide.urls[0].rule = MatchRule::ExactUrl;
        wide.urls.push(ItemUrl {
            label: String::new(),
            url: "https://app.example.com".into(),
            rule: MatchRule::ExactHost,
            primary: false,
        });
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(wide.clone());
        f.set_browser("https://example.com", None);
        assert_eq!(
            code(f.call(exact_args(&wide, "https://app.example.com/login"))),
            "tab_mismatch"
        );
    }

    /// Apple's list: a2hosting.com became hosting.com (one way), ad.nl and
    /// dpgmedia.nl share their accounts.
    #[test]
    fn associated_site_fills_on_approval_never_submits_first() {
        let mut f = fx(vec![Decision::AllowFor(Duration::from_secs(300)); 6]);
        let old = login(f.agents.id, "Old host", "https://www.a2hosting.com");
        let mut pinned = login(f.agents.id, "Pinned", "https://www.a2hosting.com");
        pinned.urls[0].rule = MatchRule::ExactHost;
        let new = login(f.agents.id, "New host", "https://hosting.com");
        let ad = login(f.agents.id, "AD", "https://www.ad.nl");
        f.tools.port.items.get_mut(&f.agents.id).unwrap().extend([
            old.clone(),
            pinned.clone(),
            new.clone(),
            ad.clone(),
        ]);
        let page = "https://my.hosting.com/login";
        f.set_browser("https://my.hosting.com", None);
        // Never submitted on its first use on the associated site.
        let mut args = exact_args(&old, page);
        args["submit"] = json!(true);
        assert_eq!(code(f.call(args)), "submit_not_allowed");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
        // Filled on the user's approval, asked again each time: the window
        // the user chose is not kept before a first use.
        ok(f.call(exact_args(&old, page)));
        ok(f.call(exact_args(&old, page)));
        assert_eq!(f.approver.calls().len(), 2);
        // An exact host rule is never widened, and `from` never comes back.
        assert_eq!(code(f.call(exact_args(&pinned, page))), "origin_mismatch");
        f.set_browser("https://www.a2hosting.com", None);
        assert_eq!(
            code(f.call(exact_args(&new, "https://www.a2hosting.com/login"))),
            "origin_mismatch"
        );
        // A shared group works both ways.
        f.set_browser("https://login.dpgmedia.nl", None);
        ok(f.call(exact_args(&ad, "https://login.dpgmedia.nl/")));
        assert_eq!(f.approver.calls().len(), 3);

        // A memory of the site alone proves no pick (the item may have
        // earned it through another URL): still a first use.
        let remember = |f: &mut Fx, key: &str| {
            let items = f.tools.port.items.get_mut(&f.agents.id).unwrap();
            let stored = items.iter_mut().find(|i| i.id == old.id).unwrap();
            let at = stored.created_at;
            stored.usage.push(onepass_core::model::usage::SiteUsage {
                site: key.into(),
                form_shape_hash: [0; 16],
                intent: onepass_core::fill_plan::intent::Intent::Login,
                step_seq: vec![],
                count: 1,
                last_at: at,
            });
        };
        remember(&mut f, "hosting.com");
        f.set_browser("https://my.hosting.com", None);
        let mut args = exact_args(&old, page);
        args["submit"] = json!(true);
        assert_eq!(code(f.call(args.clone())), "submit_not_allowed");
        // Picked by the user on this very host (the extension's menu, the
        // system's list): a login of that site like any other, there.
        remember(
            &mut f,
            &onepass_core::model::usage::associated_pick_key("my.hosting.com"),
        );
        ok(f.call(args.clone()));
        ok(f.call(args));
        assert_eq!(f.approver.calls().len(), 4, "the second one is remembered");
        // A login with a URL of its own on the page's site is ruled by it
        // alone: the other site's URL opens nothing more.
        let mut both = login(f.agents.id, "Both", "https://login.hosting.com");
        both.urls[0].rule = MatchRule::ExactHost;
        let mut second = both.urls[0].clone();
        second.url = "https://www.a2hosting.com".into();
        second.rule = MatchRule::Domain;
        both.urls.push(second);
        f.tools
            .port
            .items
            .get_mut(&f.agents.id)
            .unwrap()
            .push(both.clone());
        assert_eq!(code(f.call(exact_args(&both, page))), "origin_mismatch");
    }

    #[test]
    fn exact_host_grant_does_not_cover_sibling() {
        let (mut f, item) = exact_host_fx(vec![
            Decision::AllowFor(Duration::from_secs(300)),
            Decision::AllowOnce,
        ]);
        f.set_browser("https://app.example.com", None);
        ok(f.call(exact_args(&item, "https://app.example.com/login")));
        ok(f.call(exact_args(&item, "https://app.example.com/login")));
        assert_eq!(f.approver.calls().len(), 1);
        // Same item and registrable domain, other exact host: asked again.
        f.set_browser("https://sso.example.com", None);
        ok(f.call(exact_args(&item, "https://sso.example.com/")));
        assert_eq!(f.approver.calls().len(), 2);
    }

    #[test]
    fn hidden_item_by_id_is_no_item() {
        let mut f = fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        let mut hidden = login(f.agents.id, "Hidden", "https://github.com");
        hidden.hide_from_autofill = true;
        let mut archived = login(f.agents.id, "Archived", "https://github.com");
        archived.archived = true;
        let mut trashed = login(f.agents.id, "Trashed", "https://github.com");
        trashed.trashed_at = Some(trashed.created_at);
        let items = f.tools.port.items.get_mut(&f.agents.id).unwrap();
        items.extend([hidden.clone(), archived.clone(), trashed.clone()]);
        for i in [&hidden, &archived, &trashed] {
            assert_eq!(code(f.call(login_args(i))), "no_item", "{}", i.title);
        }
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn unknown_brand_shows_card() {
        let mut card = new_item(ItemType::CreditCard, Id::new(), "Prepaid");
        card.field_mut("number").unwrap().value =
            FieldValue::Concealed(Zeroizing::new("9999000011112222".into()));
        card.field_mut("card_type").unwrap().value = FieldValue::Menu("Débit".into());
        assert_eq!(
            super::card_shown(&card),
            "Card \u{b7}\u{b7}\u{b7}\u{b7} 2222"
        );
        card.field_mut("number").unwrap().value = FieldValue::Empty;
        assert_eq!(super::card_shown(&card), "Prepaid");
    }

    #[test]
    fn cdp_address_without_ws_scheme_is_cdp_not_local() {
        for addr in [
            "http://127.0.0.1:9222/devtools/page/x",
            "https://127.0.0.1:9222/json",
            "wss://127.0.0.1:9222/devtools/page/x",
            "127.0.0.1:9222",
            " ws://127.0.0.1:9222/devtools/page/x",
        ] {
            let mut f = fx(vec![Decision::AllowOnce]);
            let mut args = login_args(&f.github.clone());
            args["target"] = json!({"cdp": addr});
            assert_eq!(code(f.call(args)), "cdp_not_local", "{addr}");
            assert!(f.approver.calls().is_empty());
            assert!(f.log.lock().unwrap().probes.is_empty());
            assert_eq!(f.entries()[0].outcome, "cdp_not_local");
        }
        assert!(super::is_ws("WS://127.0.0.1:1/x") && super::is_ws("ws://[::1]:1/x"));
    }

    #[test]
    fn cdp_target_says_so_in_the_panel() {
        let mut f = fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        let cdp = json!({"cdp": "ws://127.0.0.1:9222/devtools/page/x"});
        let mut args = login_args(&f.github.clone());
        args["target"] = cdp.clone();
        ok(f.call(args));
        f.set_browser("https://shop.test", None);
        let mut args = card_args(&f.card.clone(), "https://shop.test/pay");
        args["target"] = cdp;
        ok(f.call(args));
        let calls = f.approver.calls();
        assert_eq!(
            calls[0].details,
            vec![
                ("site".to_owned(), "github.com".to_owned()),
                ("browser".to_owned(), "cdp".to_owned()),
                ("tab".to_owned(), "Sign in to GitHub".to_owned()),
                ("request".to_owned(), "\"request\"".to_owned()),
            ]
        );
        assert_eq!(
            calls[1].details[1],
            ("browser".to_owned(), "cdp".to_owned())
        );
        assert_eq!(calls[1].details[2].0, "card");
        // The Chrome target never shows it.
        let mut f = fx(vec![Decision::AllowOnce]);
        ok(f.call(login_args(&f.github.clone())));
        assert!(
            f.approver.calls()[0]
                .details
                .iter()
                .all(|(l, _)| l != "browser")
        );
    }

    #[test]
    fn login_grant_window_is_per_browser_target() {
        let window = Decision::AllowFor(Duration::from_secs(900));
        let cdp = json!({"cdp": "ws://127.0.0.1:9222/devtools/page/x"});
        for (first, second) in [(chrome(), cdp.clone()), (cdp.clone(), chrome())] {
            let mut f = fx(vec![window, window, Decision::AllowOnce]);
            let mut args = login_args(&f.github.clone());
            args["target"] = first.clone();
            ok(f.call(args.clone()));
            // Same target within the window: no prompt.
            ok(f.call(args.clone()));
            assert_eq!(f.approver.calls().len(), 1);
            assert_eq!(f.entries()[1].decision, "remembered");
            // The other target, same item and site: asked again.
            args["target"] = second.clone();
            ok(f.call(args.clone()));
            assert_eq!(f.approver.calls().len(), 2, "{first} then {second}");
            assert_ne!(f.entries()[2].decision, "remembered");
        }
    }

    #[test]
    fn failed_strong_auth_cancels_the_probe() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.strong = Arc::new(dev_strong(false));
        assert_eq!(code(f.call(login_args(&f.github.clone()))), "denied");
        let log = f.log.lock().unwrap();
        assert!(log.fills.is_empty());
        assert_eq!(log.cancels, vec![REQUEST_ID]);
    }

    #[test]
    fn filled_reports_only_the_known_field_names() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.browser = Some(Box::new(FakeBrowser {
            origin: "https://github.com".into(),
            title: "Sign in to GitHub".into(),
            probe_error: None,
            fill_error: None,
            log: f.log.clone(),
            filled: Some(vec![
                "password".into(),
                "hunter2".into(),
                "username".into(),
                "password".into(),
                "current_password".into(),
                "cvv".into(),
            ]),
            locked: false,
            app_name: None,
            on_probe: None,
        }));
        let out = ok(f.call(login_args(&f.github.clone())));
        assert_eq!(
            out,
            json!({"filled": ["password", "username", "cvv"], "submitted": false})
        );
    }

    fn app() -> Value {
        json!({"app": "frontmost"})
    }

    /// Spec 2026-12-01 5.1 step 7: the app's name, the page title, the
    /// domain and the mission's quoted request.
    #[test]
    fn app_target_reaches_the_browser_and_says_so_in_the_panel() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.browser = Some(Box::new(FakeBrowser {
            origin: "https://github.com".into(),
            title: "Sign in to GitHub".into(),
            probe_error: None,
            fill_error: None,
            log: f.log.clone(),
            filled: None,
            locked: false,
            app_name: Some("Claude".into()),
            on_probe: None,
        }));
        let id = f
            .tools
            .missions
            .lock()
            .unwrap()
            .open_mission(
                &TestSigner,
                "team:T:agent",
                vec!["github.com".into()],
                "connecte-toi a GitHub",
                Duration::from_secs(3_600),
                "mac",
                1_000_000,
            )
            .unwrap()
            .0
            .id;
        let mut args = login_args(&f.github.clone());
        args["target"] = app();
        args["mission_id"] = json!(id);
        ok(f.call(args));
        assert_eq!(f.log.lock().unwrap().targets, vec![BrowserTarget::App]);
        assert_eq!(
            f.approver.calls()[0].details,
            vec![
                ("site".to_owned(), "github.com".to_owned()),
                ("browser".to_owned(), "app".to_owned()),
                ("app".to_owned(), "Claude".to_owned()),
                ("tab".to_owned(), "Sign in to GitHub".to_owned()),
                ("request".to_owned(), "\"connecte-toi a GitHub\"".to_owned()),
            ]
        );
    }

    /// A mission this process does not hold the text of (opened by another
    /// server) shows no request line.
    #[test]
    fn mission_without_text_here_shows_no_request() {
        let mut f = fx(vec![Decision::AllowOnce]);
        // A second store over the same file: it reads the mission, never
        // its text.
        let path = f._dir.path().join("missions.json");
        f.tools.missions = Arc::new(Mutex::new(onepass_guard::missions::MissionStore::open(
            path, "acct",
        )));
        ok(f.call(login_args(&f.github.clone())));
        assert!(
            f.approver.calls()[0]
                .details
                .iter()
                .all(|(l, _)| l != "request")
        );
    }

    /// A fake browser on github.com whose probe ends the fixture agent's
    /// mission, as "Fermer la mission" on the Mac or the phone would while
    /// the agent waits.
    fn closing_browser(f: &Fx) -> Box<FakeBrowser> {
        let missions = f.tools.missions.clone();
        Box::new(FakeBrowser {
            origin: "https://github.com".into(),
            title: "Sign in to GitHub".into(),
            probe_error: None,
            fill_error: None,
            log: f.log.clone(),
            filled: None,
            locked: false,
            app_name: None,
            on_probe: Some(Box::new(move || {
                missions
                    .lock()
                    .unwrap()
                    .close(
                        &TestSigner,
                        "team:T:agent",
                        onepass_guard::missions::MissionEnd::ClosedByUser,
                    )
                    .unwrap();
            })),
        })
    }

    #[test]
    fn mission_closed_during_probe_and_approval_fills_nothing() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.browser = Some(closing_browser(&f));
        let m = refused(f.call(login_args(&f.github.clone())));
        assert!(m.starts_with("mission_required: "), "{m}");
        let log = f.log.lock().unwrap();
        assert_eq!(log.probes.len(), 1);
        assert!(log.fills.is_empty());
        assert_eq!(log.cancels, vec![REQUEST_ID]);
        drop(log);
        // The panel was answered; the fill still did not happen.
        assert_eq!(f.approver.calls().len(), 1);
        let entries = f.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].outcome, onepass_guard::OUTCOME_MISSION_REQUIRED);
    }

    /// Within a remembered window no panel shows: the mission check right
    /// before the fill is then the only one after the probe.
    #[test]
    fn mission_closed_under_a_remembered_window_fills_nothing() {
        let mut f = fx(vec![Decision::AllowFor(Duration::from_secs(300))]);
        let args = login_args(&f.github.clone());
        ok(f.call(args.clone()));
        f.tools.browser = Some(closing_browser(&f));
        assert_eq!(code(f.call(args)), "mission_required");
        assert_eq!(f.approver.calls().len(), 1);
        let log = f.log.lock().unwrap();
        assert_eq!(log.fills.len(), 1);
        assert_eq!(log.cancels, vec![REQUEST_ID]);
    }

    /// The app target reports a card's expiry as two fields.
    #[test]
    fn card_expiry_in_two_fields_is_reported() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.browser = Some(Box::new(FakeBrowser {
            origin: "https://shop.test".into(),
            title: "Pay".into(),
            probe_error: None,
            fill_error: None,
            log: f.log.clone(),
            filled: Some(vec![
                "number".into(),
                "exp_month".into(),
                "exp_year".into(),
                "cvv".into(),
            ]),
            locked: false,
            app_name: Some("Claude".into()),
            on_probe: None,
        }));
        let mut args = card_args(&f.card.clone(), "https://shop.test/pay");
        args["target"] = app();
        let out = ok(f.call(args));
        assert_eq!(
            out,
            json!({"filled": ["number", "exp_month", "exp_year", "cvv"], "submitted": false})
        );
    }

    #[test]
    fn app_errors_keep_their_names() {
        for (e, name) in [
            (BrowserError::AppNotAllowed, "app_not_allowed"),
            (BrowserError::NoPageUrl, "no_page_url"),
        ] {
            let mut f = fx(vec![Decision::AllowOnce]);
            f.set_browser("https://github.com", Some(e));
            let mut args = login_args(&f.github.clone());
            args["target"] = app();
            assert_eq!(code(f.call(args)), name);
            assert!(f.approver.calls().is_empty());
        }
    }

    #[test]
    fn login_grant_window_never_crosses_into_the_app_target() {
        let window = Decision::AllowFor(Duration::from_secs(900));
        for (first, second) in [(chrome(), app()), (app(), chrome())] {
            let mut f = fx(vec![window, Decision::AllowOnce]);
            let mut args = login_args(&f.github.clone());
            args["target"] = first.clone();
            ok(f.call(args.clone()));
            args["target"] = second.clone();
            ok(f.call(args));
            assert_eq!(f.approver.calls().len(), 2, "{first} then {second}");
        }
    }

    #[test]
    fn mac_locked_refuses_app_target() {
        let mut f = fx(vec![Decision::AllowOnce]);
        f.tools.browser = Some(Box::new(FakeBrowser {
            origin: "https://github.com".into(),
            title: "Sign in to GitHub".into(),
            probe_error: None,
            fill_error: None,
            log: f.log.clone(),
            filled: None,
            locked: true,
            app_name: None,
            on_probe: None,
        }));
        let mut args = login_args(&f.github.clone());
        args["target"] = app();
        let m = refused(f.call(args));
        assert!(m.starts_with("no_browser"), "{m}");
        assert!(f.approver.calls().is_empty());
        assert!(f.log.lock().unwrap().probes.is_empty());
    }

    #[test]
    fn locked_mac_is_no_browser_before_item_lookup_and_prompt() {
        for target in [
            chrome(),
            json!({"cdp": "ws://127.0.0.1:9222/devtools/page/x"}),
            app(),
        ] {
            let mut f = fx(vec![Decision::AllowOnce]);
            f.tools.browser = Some(Box::new(FakeBrowser {
                origin: "https://github.com".into(),
                title: "Sign in to GitHub".into(),
                probe_error: None,
                fill_error: None,
                log: f.log.clone(),
                filled: None,
                locked: true,
                app_name: None,
                on_probe: None,
            }));
            // An unknown item: the refusal comes first all the same.
            let out = f.call(
                json!({"query": "nothing", "url": "https://github.com/login",
                "kind": "login", "target": target}),
            );
            let m = refused(out);
            assert!(m.starts_with("no_browser"), "{m}");
            assert!(m.contains("unlock the Mac"), "{m}");
            assert!(f.approver.calls().is_empty());
            assert!(f.log.lock().unwrap().probes.is_empty());
        }
    }

    #[test]
    fn secret_rate_limit_runs_before_the_probe() {
        let mut f = fx(vec![Decision::AllowOnce, Decision::AllowOnce]);
        f.tools.throttle = Throttle::new(Limits {
            prompts_per_min: 1000,
            secret_per_min: 1,
            denials_before_cooldown: 1000,
            cooldown: Duration::from_secs(1),
        });
        ok(f.call(login_args(&f.github.clone())));
        let m = refused(f.call(login_args(&f.github.clone())));
        assert!(m.contains("rate"), "{m}");
        // The second call never reached the browser.
        assert_eq!(f.log.lock().unwrap().probes.len(), 1);
        assert_eq!(f.approver.calls().len(), 1);
    }
}
