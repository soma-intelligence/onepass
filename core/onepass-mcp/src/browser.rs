//! The browser behind `fill_in_browser` (spec 2026-11-07 sections 3 to 6).
//!
//! The MCP crate never talks to a browser itself: it asks a [`BrowserFill`]
//! to look at the page the agent is on ([`BrowserFill::probe`]), checks the
//! policy and asks the user, then has it fill the approved item
//! ([`BrowserFill::fill`]) or drop the probe ([`BrowserFill::cancel`]). The
//! app implements it over its bridge to the Chrome extension and to the Mac
//! fill helper (the frontmost app's web page), and over a local CDP client
//! for browsers an agent drives. No value ever comes back
//! through this trait: only field names and whether a form was submitted.

use onepass_core::Id;
use onepass_core::model::Item;

/// The browser a fill goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserTarget {
    /// Chrome with the OnePass extension (phase 1).
    Chrome,
    /// A page reached over the Chrome DevTools Protocol, by its `ws://`
    /// address (phase 2). Whether it is local is the implementation's check.
    Cdp(String),
    /// The web page of the frontmost app (such as the built-in browser of
    /// the Claude desktop app), filled by the Mac fill helper.
    App,
}

/// What is filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillKind {
    /// Username and password of a Login item.
    Login,
    /// Number, holder, expiry and code of a credit card.
    Card,
}

impl FillKind {
    /// The audit and approval action of this kind.
    pub fn action(self) -> &'static str {
        match self {
            FillKind::Login => "fill_login",
            FillKind::Card => "fill_card",
        }
    }
}

/// The page the agent is on, as the browser saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageProbe {
    /// Title of the tab (for the app target, of the web area), shown to
    /// the user only (never logged).
    pub tab_title: String,
    /// The frontmost app's name, for the app target only; shown to the
    /// user only (never logged).
    pub app_name: Option<String>,
    /// Origin of the page (`https://host[:port]`).
    pub origin: String,
    /// The page handle the fill must land on: the document id for Chrome,
    /// the target id for CDP.
    pub handle: String,
    /// The bridge request this probe opened (0 for CDP). Never returned to
    /// the agent nor logged.
    pub request_id: u64,
}

/// What a fill did: the names of the fields filled, and whether the form
/// was submitted. Never a value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillOutcome {
    pub filled: Vec<String>,
    pub submitted: bool,
}

/// Why the browser could not probe or fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserError {
    /// No browser is connected.
    NoBrowser,
    /// The browser did not answer in time.
    Timeout,
    /// The active tab is not the page the agent named, or it changed.
    TabMismatch,
    /// The page's origin is not the approved one.
    OriginMismatch,
    /// The fields are in a frame of another site.
    CrossSiteFrame,
    /// No field to fill on the page.
    NoFields,
    /// The CDP address is not on this machine.
    CdpNotLocal,
    /// The Mac is locked (a session the phone opened for agents only): no
    /// browser fill until the user unlocks it. Named `no_browser`.
    MacLocked,
    /// The frontmost app is not one the fill helper may fill.
    AppNotAllowed,
    /// The frontmost app's focused web area gives no page URL.
    NoPageUrl,
}

impl BrowserError {
    /// The error name the tool returns.
    pub fn code(self) -> &'static str {
        match self {
            BrowserError::NoBrowser => "no_browser",
            BrowserError::Timeout => "timeout",
            BrowserError::TabMismatch => "tab_mismatch",
            BrowserError::OriginMismatch => "origin_mismatch",
            BrowserError::CrossSiteFrame => "cross_site_frame",
            BrowserError::NoFields => "no_fields",
            BrowserError::CdpNotLocal => "cdp_not_local",
            BrowserError::MacLocked => "no_browser",
            BrowserError::AppNotAllowed => "app_not_allowed",
            BrowserError::NoPageUrl => "no_page_url",
        }
    }

    /// A short explanation, free of page or vault data.
    pub fn text(self) -> &'static str {
        match self {
            BrowserError::NoBrowser => "no browser connected to OnePass",
            BrowserError::Timeout => "the browser did not answer in time",
            BrowserError::TabMismatch => "the active tab is not on this site",
            BrowserError::OriginMismatch => "the page is not on the item's site",
            BrowserError::CrossSiteFrame => "the fields are in a frame of another site",
            BrowserError::NoFields => "no field to fill on the page",
            BrowserError::CdpNotLocal => "the CDP address is not on this machine",
            BrowserError::MacLocked => {
                "the Mac is locked: ask the user to unlock the Mac, then try again"
            }
            BrowserError::AppNotAllowed => "the frontmost app is not one OnePass fills",
            BrowserError::NoPageUrl => "the frontmost app shows no web page address",
        }
    }
}

/// A browser OnePass can fill into for an agent.
pub trait BrowserFill: Send {
    /// Whether a fill may start at all, before the item is looked up or
    /// anyone is asked: `MacLocked` while the session serves agents only.
    fn ready(&self) -> Result<(), BrowserError> {
        Ok(())
    }

    /// Looks at the page `client_id` says it is on (`url`), in `target`.
    fn probe(
        &self,
        client_id: &str,
        target: &BrowserTarget,
        url: &str,
    ) -> Result<PageProbe, BrowserError>;

    /// Fills `item` (of `vault_id`) into the probed page, once, after the
    /// user approved. `submit` presses the sign-in button (logins only).
    /// `with_totp`: a login may also get the current one-time code (the
    /// client holds the `totp` scope and the user approved this very call
    /// with its strong gesture); otherwise the code is never written.
    #[allow(clippy::too_many_arguments)]
    fn fill(
        &self,
        client_id: &str,
        target: &BrowserTarget,
        probe: &PageProbe,
        item: &Item,
        vault_id: Id,
        kind: FillKind,
        submit: bool,
        with_totp: bool,
    ) -> Result<FillOutcome, BrowserError>;

    /// Drops a probe that will not be filled (refused, denied, failed).
    fn cancel(&self, _probe: &PageProbe) {}
}

#[cfg(test)]
mod tests {
    use super::BrowserError;

    #[test]
    fn app_errors_map_to_codes() {
        assert_eq!(BrowserError::AppNotAllowed.code(), "app_not_allowed");
        assert_eq!(BrowserError::NoPageUrl.code(), "no_page_url");
        for e in [BrowserError::AppNotAllowed, BrowserError::NoPageUrl] {
            assert!(!e.text().is_empty());
        }
    }
}
