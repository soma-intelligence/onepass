//! The device's autofill history (`crate::autofill_history`): record an
//! event, read a site's events, the learned bonuses of a site, the choices
//! of a browser profile on every site, the switch, clear. Every call is a
//! no-op on a store that keeps no history, so a fill never fails for want of
//! one.

use std::collections::{BTreeMap, BTreeSet};

use time::OffsetDateTime;

use super::Repository;
use crate::Result;
use crate::autofill_history::{
    AutofillEvent, ClientContext, HistoryKeys, MAX_CHOICES, MAX_PER_SITE, MAX_TOTAL, expired,
};
use crate::fill_plan::learned;
use crate::id::Id;
use crate::store::RecordStore;

/// Local meta key of the switch: absent or `[1]` on, `[0]` off.
const SWITCH_KEY: &str = "autofill.history";
/// A full sweep of expired rows every this many appends (by `seq`).
const SWEEP_EVERY: i64 = 128;
/// Rows opened at a time by `autofill_choices`.
const CHOICES_PAGE: usize = 500;
/// Browser profiles whose choices stay cached, the oldest read dropped.
const CACHED_CLIENTS: usize = 4;

/// What `autofill_choices` read last, valid while the store's
/// `autofill_mark` is `mark`: a list of suggestions shown writes a row too,
/// so the next menu must not open every row again.
#[derive(Default)]
pub(crate) struct ChoicesCache {
    mark: (i64, usize),
    by_client: Vec<(ClientContext, Vec<AutofillEvent>)>,
}

impl ChoicesCache {
    /// `ev` was appended between the marks `before` and `after`: only the
    /// choices of its own profile changed. Kept only when that append is
    /// all that happened (another process may write too).
    fn appended(&mut self, ev: &AutofillEvent, before: (i64, usize), after: (i64, usize)) {
        if ev.is_choice() {
            self.by_client.retain(|(c, _)| !c.same_context(&ev.client));
        }
        if self.mark == before && after.0 == before.0 + 1 && after.1 >= before.1 {
            self.mark = after;
        }
    }
}

impl<S: RecordStore> Repository<S> {
    fn history_keys(&self) -> Result<HistoryKeys> {
        let ikm = self.account.keyset().kem.to_bytes();
        HistoryKeys::derive(&ikm, self.account_id())
    }

    /// Whether the autofill history is on for this device (on by default:
    /// it never leaves the device).
    pub fn autofill_history_enabled(&self) -> Result<bool> {
        if !self.store.keeps_autofill_history() {
            return Ok(false);
        }
        Ok(self.store.local_meta(SWITCH_KEY)?.as_deref() != Some(&[0]))
    }

    /// Whether a choice made now is kept: the history is on, and Travel Mode
    /// is off. Then a choice the history does not know was not made here.
    pub fn autofill_history_records(&self) -> Result<bool> {
        Ok(!self.travelling && self.autofill_history_enabled()?)
    }

    /// Turn the history on or off. Off erases it at once.
    pub fn set_autofill_history_enabled(&mut self, on: bool) -> Result<()> {
        if !self.store.keeps_autofill_history() {
            return Ok(());
        }
        if !on {
            self.choices = ChoicesCache::default();
            self.store.autofill_clear()?;
            // The over-sharing store follows the same switch.
            self.clear_shared_fields()?;
        }
        self.store.set_local_meta(SWITCH_KEY, Some(&[u8::from(on)]))
    }

    /// Record one event (validated, sealed, filed under its site tag,
    /// trimmed to the caps). Nothing is written while the history is off,
    /// during Travel Mode, or on a store without history: `false`.
    pub fn record_autofill_event(&mut self, ev: AutofillEvent) -> Result<bool> {
        if self.travelling || !self.autofill_history_enabled()? {
            return Ok(false);
        }
        let mut ev = ev.validated()?;
        if ev.device_id.is_none() {
            ev.device_id = self.chain.device_id;
        }
        let keys = self.history_keys()?;
        let tag = keys.site_tag(&ev.site);
        let blob = keys.seal_event(&tag, &ev)?;
        let before = self.store.autofill_mark()?;
        self.store
            .autofill_append(&tag, &blob, MAX_PER_SITE, MAX_TOTAL)?;
        let after = self.store.autofill_mark()?;
        self.choices.appended(&ev, before, after);
        let rows = self.store.autofill_rows(Some(&tag))?;
        if rows
            .last()
            .is_some_and(|(seq, _, _)| seq % SWEEP_EVERY == 0)
        {
            self.prune_autofill_history(ev.at)?;
        }
        Ok(true)
    }

    /// The events of `site` (a registrable domain), oldest first. Rows past
    /// the retention, or that no longer open (another keyset after a
    /// rotation, a damaged row), are deleted on the way.
    pub fn autofill_events_for_site(
        &mut self,
        site: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<AutofillEvent>> {
        if !self.autofill_history_enabled()? {
            return Ok(Vec::new());
        }
        let keys = self.history_keys()?;
        let site = site.trim().to_ascii_lowercase();
        let tag = keys.site_tag(&site);
        let mut out = Vec::new();
        let mut dead = Vec::new();
        for (seq, t, data) in self.store.autofill_rows(Some(&tag))? {
            match keys.open_event(&t, &data) {
                Ok(ev) if ev.site == site && !expired(&ev, now) => out.push(ev),
                _ => dead.push(seq),
            }
        }
        if !dead.is_empty() {
            self.store.autofill_delete(&dead)?;
        }
        Ok(out)
    }

    /// The learned bonus of each item on `site` for a plan made in
    /// `client` (`fill_plan::learned::affinity`); empty while the history
    /// is off. Travel Mode: empty too.
    pub fn autofill_affinity(
        &mut self,
        site: &str,
        client: &ClientContext,
        now: OffsetDateTime,
    ) -> Result<BTreeMap<Id, i64>> {
        if self.travelling {
            return Ok(BTreeMap::new());
        }
        let events = self.autofill_events_for_site(site, now)?;
        Ok(learned::affinity(&events, client, now))
    }

    /// The last choices made in `client` on every site, newest first, at
    /// most `MAX_CHOICES`: what the environment of a browser profile is
    /// learned from (`fill_plan::environment`). Empty while the history is
    /// off, during Travel Mode, or on a store without history. Kept in
    /// memory for the session until a choice, a forgotten site or a clear
    /// changes them, so an event may have expired since: `learn` checks.
    pub fn autofill_choices(
        &mut self,
        client: &ClientContext,
        now: OffsetDateTime,
    ) -> Result<&[AutofillEvent]> {
        if self.travelling || !self.autofill_history_enabled()? {
            self.choices = ChoicesCache::default();
            return Ok(&[]);
        }
        let mark = self.store.autofill_mark()?;
        if self.choices.mark != mark {
            self.choices = ChoicesCache {
                mark,
                by_client: Vec::new(),
            };
        }
        let known = |c: &ChoicesCache| c.by_client.iter().position(|(c, _)| c.same_context(client));
        let at = match known(&self.choices) {
            Some(i) => i,
            None => {
                let read = self.read_choices(client, now)?;
                let list = &mut self.choices.by_client;
                if list.len() >= CACHED_CLIENTS {
                    list.remove(0);
                }
                list.push((client.clone(), read));
                list.len() - 1
            }
        };
        Ok(&self.choices.by_client[at].1)
    }

    /// Rows that do not open or are past the retention are left out here,
    /// and deleted by the next sweep.
    fn read_choices(
        &self,
        client: &ClientContext,
        now: OffsetDateTime,
    ) -> Result<Vec<AutofillEvent>> {
        let keys = self.history_keys()?;
        let mut out = Vec::new();
        let mut before = i64::MAX;
        loop {
            let rows = self.store.autofill_rows_before(before, CHOICES_PAGE)?;
            let Some((last, _, _)) = rows.last() else {
                return Ok(out);
            };
            before = *last;
            for (_, tag, data) in &rows {
                let Ok(ev) = keys.open_event(tag, data) else {
                    continue;
                };
                if ev.is_choice() && ev.client.same_context(client) && !expired(&ev, now) {
                    out.push(ev);
                    if out.len() == MAX_CHOICES {
                        return Ok(out);
                    }
                }
            }
        }
    }

    /// Delete every row past the retention or that no longer opens: how
    /// many went.
    pub fn prune_autofill_history(&mut self, now: OffsetDateTime) -> Result<usize> {
        if !self.store.keeps_autofill_history() {
            return Ok(0);
        }
        let keys = self.history_keys()?;
        let dead: Vec<i64> = self
            .store
            .autofill_rows(None)?
            .into_iter()
            .filter(|(_, t, data)| !keys.open_event(t, data).is_ok_and(|e| !expired(&e, now)))
            .map(|(seq, _, _)| seq)
            .collect();
        if !dead.is_empty() {
            self.store.autofill_delete(&dead)?;
        }
        Ok(dead.len())
    }

    /// Erase the whole history of this device: how many events went.
    pub fn clear_autofill_history(&mut self) -> Result<usize> {
        if !self.store.keeps_autofill_history() {
            return Ok(0);
        }
        self.choices = ChoicesCache::default();
        self.clear_shared_fields()?;
        self.store.autofill_clear()
    }

    /// Erase the events of one site (with "forget this site").
    pub fn forget_autofill_site(&mut self, site: &str) -> Result<usize> {
        if !self.store.keeps_autofill_history() {
            return Ok(0);
        }
        let tag = self
            .history_keys()?
            .site_tag(&site.trim().to_ascii_lowercase());
        let seqs: Vec<i64> = self
            .store
            .autofill_rows(Some(&tag))?
            .into_iter()
            .map(|(seq, _, _)| seq)
            .collect();
        self.store.autofill_delete(&seqs)?;
        Ok(seqs.len())
    }

    /// The sites and apps (`app_site` keys) where the user chose an item
    /// `known` accepts, for the settings screen. Empty during Travel Mode.
    pub fn autofill_history_sites(&self, known: impl Fn(Id) -> bool) -> Result<BTreeSet<String>> {
        if self.travelling || !self.store.keeps_autofill_history() {
            return Ok(BTreeSet::new());
        }
        let keys = self.history_keys()?;
        Ok(self
            .store
            .autofill_rows(None)?
            .iter()
            .filter_map(|(_, tag, data)| keys.open_event(tag, data).ok())
            .filter(|e| e.is_choice() && e.item_id.is_some_and(&known))
            .map(|e| e.site)
            .collect())
    }

    /// How many events the device keeps (for the settings screen).
    pub fn autofill_history_count(&self) -> Result<usize> {
        if !self.store.keeps_autofill_history() {
            return Ok(0);
        }
        Ok(self.store.autofill_rows(None)?.len())
    }
}
