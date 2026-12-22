//! The device's autofill history: sealed rows in the SyncStore file, the
//! learned order per browser profile, the switch, clear, forget a site,
//! retention and caps, a database from before the table, and nothing on
//! the sync outbox.

mod common;

use common::*;
use onepass_core::autofill_history::{
    AutofillAction, AutofillEvent, BrowserKind, ClientContext, EventSource, MAX_CHOICES,
    MAX_PER_SITE, RETENTION_DAYS,
};
use onepass_core::fill_plan::learned::just_picked;
use onepass_core::fill_plan::score::{
    Candidate, CandidateKind, MatchQuality, Tiebreak, UsageSignal, order, settle_pick,
};

fn client(profile: &str) -> ClientContext {
    ClientContext {
        browser: BrowserKind::Chrome,
        profile_id: Some(profile.into()),
        profile_name: Some(format!("Profile {profile}")),
    }
}

fn event(item: Id, action: AutofillAction, c: &ClientContext, when: i64) -> AutofillEvent {
    AutofillEvent {
        at: at(when),
        action,
        source: EventSource::Extension,
        site: "example.com".into(),
        item_id: Some(item),
        rank: Some(0),
        shown: vec![],
        client: c.clone(),
        device_id: None,
    }
}

fn cand(item: Id, usage: Option<UsageSignal>, affinity: i64) -> Candidate {
    Candidate {
        item_id: item,
        kind: CandidateKind::Login,
        quality: MatchQuality::Exact,
        favorite: false,
        updated_at: 0,
        title: "same".into(),
        username_hash: None,
        usage,
        has_totp: false,
        affinity,
        hint: 0,
        private_vault: true,
    }
}

fn rows(dev: &Device) -> Vec<(Vec<u8>, Vec<u8>)> {
    let conn = rusqlite::Connection::open(&dev.path).unwrap();
    let mut stmt = conn
        .prepare("SELECT site_tag, data FROM autofill_events ORDER BY seq")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn work_profile_learns_its_account_and_rows_are_sealed() {
    let (mut dev, _sk) = Device::create();
    let (work_acct, home_acct) = (Id::new(), Id::new());
    let (work, home) = (client("work-1"), client("home-2"));
    assert!(dev.repo().autofill_history_enabled().unwrap());
    for t in 0..2 {
        assert!(
            dev.repo()
                .record_autofill_event(event(work_acct, AutofillAction::Picked, &work, T0 + t))
                .unwrap()
        );
    }
    dev.repo()
        .record_autofill_event(event(home_acct, AutofillAction::Picked, &home, T0 + 10))
        .unwrap();
    // The home account was used last on the site (any profile).
    let last = Some(UsageSignal {
        last_on_site: true,
        same_shape: false,
        count: 1,
        last_at: T0 + 10,
    });
    let now = at(T0 + 20);
    let rank = |dev: &mut Device, c: &ClientContext| -> Id {
        let aff = dev.repo().autofill_affinity("example.com", c, now).unwrap();
        let get = |id: Id| aff.get(&id).copied().unwrap_or(0);
        let mut v = vec![
            cand(home_acct, last, get(home_acct)),
            cand(work_acct, None, get(work_acct)),
        ];
        let history = dev.repo().autofill_history_records().unwrap();
        let choices = dev.repo().autofill_choices(c, now).unwrap();
        let picked = just_picked(choices, "example.com", c, now);
        for c in &mut v {
            settle_pick(c, picked, history, T0 + 20);
        }
        order(&mut v, None, T0 + 20, Tiebreak::Title);
        v[0].item_id
    };
    assert_eq!(rank(&mut dev, &work), work_acct);
    assert_eq!(rank(&mut dev, &home), home_acct);

    // On disk: neither the site nor the profile in clear, and the events
    // survive a lock and an unlock.
    let raw = rows(&dev);
    assert_eq!(raw.len(), 3);
    for (tag, data) in &raw {
        assert_eq!(tag.len(), 32);
        for needle in ["example.com", "work-1", "Profile work"] {
            assert!(!String::from_utf8_lossy(data).contains(needle));
            assert!(!String::from_utf8_lossy(tag).contains(needle));
        }
    }
    let evs = dev
        .repo()
        .autofill_events_for_site("example.com", now)
        .unwrap();
    assert_eq!(evs.len(), 3);
    assert_eq!(evs[0].client, work);
    // Device-local: nothing for the server.
    let before = outbox(&dev).len();
    dev.repo()
        .record_autofill_event(event(work_acct, AutofillAction::Filled, &work, T0 + 30))
        .unwrap();
    assert_eq!(outbox(&dev).len(), before);
}

#[test]
fn switch_off_erases_and_stops_recording() {
    let (mut dev, _sk) = Device::create();
    let c = client("p");
    let item = Id::new();
    dev.repo()
        .record_autofill_event(event(item, AutofillAction::Picked, &c, T0))
        .unwrap();
    assert_eq!(dev.repo().autofill_history_count().unwrap(), 1);
    assert!(dev.repo().autofill_history_records().unwrap());
    dev.repo().set_autofill_history_enabled(false).unwrap();
    assert!(!dev.repo().autofill_history_enabled().unwrap());
    assert!(!dev.repo().autofill_history_records().unwrap());
    assert_eq!(dev.repo().autofill_history_count().unwrap(), 0);
    assert!(
        !dev.repo()
            .record_autofill_event(event(item, AutofillAction::Picked, &c, T0 + 1))
            .unwrap()
    );
    assert!(
        dev.repo()
            .autofill_affinity("example.com", &c, at(T0 + 2))
            .unwrap()
            .is_empty()
    );
    assert!(rows(&dev).is_empty());
    // The switch is per device and survives a reopen.
    let sk = _sk;
    dev.lock();
    dev.unlock(&sk);
    assert!(!dev.repo().autofill_history_enabled().unwrap());
    dev.repo().set_autofill_history_enabled(true).unwrap();
    assert!(
        dev.repo()
            .record_autofill_event(event(item, AutofillAction::Picked, &c, T0 + 3))
            .unwrap()
    );
}

#[test]
fn clear_and_forget_site() {
    let (mut dev, _sk) = Device::create();
    let c = client("p");
    let item = Id::new();
    dev.repo()
        .record_autofill_event(event(item, AutofillAction::Picked, &c, T0))
        .unwrap();
    let mut other = event(item, AutofillAction::Picked, &c, T0);
    other.site = "other.org".into();
    dev.repo().record_autofill_event(other).unwrap();
    assert_eq!(dev.repo().forget_site_usage("example.com").unwrap(), 0);
    let now = at(T0 + 1);
    assert!(
        dev.repo()
            .autofill_events_for_site("example.com", now)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        dev.repo()
            .autofill_events_for_site("other.org", now)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(dev.repo().clear_autofill_history().unwrap(), 1);
    assert_eq!(dev.repo().autofill_history_count().unwrap(), 0);
}

#[test]
fn retention_and_caps() {
    let (mut dev, _sk) = Device::create();
    let c = client("p");
    let item = Id::new();
    dev.repo()
        .record_autofill_event(event(item, AutofillAction::Picked, &c, T0))
        .unwrap();
    // Past the retention: not read, and deleted on the way.
    let late = at(T0 + (RETENTION_DAYS + 1) * 86_400);
    assert!(
        dev.repo()
            .autofill_events_for_site("example.com", late)
            .unwrap()
            .is_empty()
    );
    assert!(rows(&dev).is_empty());
    for t in 0..(MAX_PER_SITE as i64 + 5) {
        dev.repo()
            .record_autofill_event(event(item, AutofillAction::Shown, &c, T0 + t))
            .unwrap();
    }
    let evs = dev
        .repo()
        .autofill_events_for_site("example.com", at(T0 + 1000))
        .unwrap();
    assert_eq!(evs.len(), MAX_PER_SITE);
    // The oldest went first.
    assert_eq!(evs[0].at, at(T0 + 5));
}

#[test]
fn invalid_events_are_refused() {
    let (mut dev, _sk) = Device::create();
    let mut e = event(Id::new(), AutofillAction::Picked, &client("p"), T0);
    e.client.profile_id = Some("not opaque!".into());
    assert!(matches!(
        dev.repo().record_autofill_event(e),
        Err(Error::Validation(_))
    ));
    assert_eq!(dev.repo().autofill_history_count().unwrap(), 0);
}

/// A device file from before the table opens, gains it, keeps its rows.
#[test]
fn database_from_before_the_table_opens() {
    let (mut dev, sk) = Device::create();
    dev.lock();
    {
        let conn = rusqlite::Connection::open(&dev.path).unwrap();
        conn.execute_batch("DROP INDEX autofill_events_site; DROP TABLE autofill_events;")
            .unwrap();
    }
    dev.unlock(&sk);
    dev.repo()
        .record_autofill_event(event(Id::new(), AutofillAction::Picked, &client("p"), T0))
        .unwrap();
    assert_eq!(rows(&dev).len(), 1);
}

/// Rows sealed under another account's keys never open: dropped.
#[test]
fn rows_of_another_keyset_are_dropped() {
    let (mut a, _ska) = Device::create();
    let (mut b, _skb) = Device::create();
    let c = client("p");
    a.repo()
        .record_autofill_event(event(Id::new(), AutofillAction::Picked, &c, T0))
        .unwrap();
    // A's rows copied into B's file: B cannot open them and drops them.
    let raw = rows(&a);
    {
        let conn = rusqlite::Connection::open(&b.path).unwrap();
        for (tag, data) in &raw {
            conn.execute(
                "INSERT INTO autofill_events (site_tag, data) VALUES (?1, ?2)",
                rusqlite::params![tag, data],
            )
            .unwrap();
        }
    }
    assert_eq!(b.repo().prune_autofill_history(at(T0)).unwrap(), 1);
    assert!(rows(&b).is_empty());
}

fn on_site(mut e: AutofillEvent, site: &str) -> AutofillEvent {
    e.site = site.into();
    e
}

/// The items of `autofill_choices`, newest first.
fn choices(dev: &mut Device, c: &ClientContext, when: i64) -> Vec<Id> {
    dev.repo()
        .autofill_choices(c, at(when))
        .unwrap()
        .iter()
        .map(|e| e.item_id.unwrap())
        .collect()
}

#[test]
fn choices_of_a_profile_span_every_site() {
    let (mut dev, _sk) = Device::create();
    let (work, home) = (client("work"), client("home"));
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let pick = |i, c: &ClientContext, t| event(i, AutofillAction::Picked, c, t);
    let r = dev.repo();
    r.record_autofill_event(pick(a, &work, T0)).unwrap();
    r.record_autofill_event(on_site(pick(b, &work, T0 + 1), "other.org"))
        .unwrap();
    r.record_autofill_event(on_site(pick(b, &work, T0 + 2), "macapp://com.a.App"))
        .unwrap();
    r.record_autofill_event(pick(c, &home, T0 + 3)).unwrap();
    // A list shown is no choice.
    r.record_autofill_event(event(c, AutofillAction::Shown, &work, T0 + 4))
        .unwrap();
    assert_eq!(choices(&mut dev, &work, T0 + 5), [b, b, a]);
    assert_eq!(choices(&mut dev, &home, T0 + 5), [c]);
    assert!(choices(&mut dev, &client("new"), T0 + 5).is_empty());
    // Past the retention: not read.
    let late = T0 + (RETENTION_DAYS + 1) * 86_400;
    dev.lock();
    dev.unlock(&_sk);
    assert!(choices(&mut dev, &work, late).is_empty());
}

#[test]
fn the_cached_choices_follow_the_history() {
    let (mut dev, _sk) = Device::create();
    let c = client("p");
    let (a, b) = (Id::new(), Id::new());
    let pick = |i, t| event(i, AutofillAction::Picked, &c, t);
    dev.repo().record_autofill_event(pick(a, T0)).unwrap();
    assert_eq!(choices(&mut dev, &c, T0), [a]);
    // A choice recorded.
    dev.repo()
        .record_autofill_event(on_site(pick(b, T0 + 1), "other.org"))
        .unwrap();
    assert_eq!(choices(&mut dev, &c, T0 + 1), [b, a]);
    // A list shown changes nothing, and the cache stays right after it.
    dev.repo()
        .record_autofill_event(event(a, AutofillAction::Shown, &c, T0 + 2))
        .unwrap();
    assert_eq!(choices(&mut dev, &c, T0 + 2), [b, a]);
    // A site forgotten.
    dev.repo().forget_site_usage("other.org").unwrap();
    assert_eq!(choices(&mut dev, &c, T0 + 3), [a]);
    // Another process wrote to the file: a row less is seen too.
    dev.repo().record_autofill_event(pick(b, T0 + 4)).unwrap();
    assert_eq!(choices(&mut dev, &c, T0 + 4), [b, a]);
    let conn = rusqlite::Connection::open(&dev.path).unwrap();
    conn.execute(
        "DELETE FROM autofill_events WHERE seq = (SELECT MAX(seq) FROM autofill_events)",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(choices(&mut dev, &c, T0 + 5), [a]);
    // The history cleared, then off.
    dev.repo().clear_autofill_history().unwrap();
    assert!(choices(&mut dev, &c, T0 + 6).is_empty());
    dev.repo().record_autofill_event(pick(a, T0 + 7)).unwrap();
    assert_eq!(choices(&mut dev, &c, T0 + 7), [a]);
    dev.repo().set_autofill_history_enabled(false).unwrap();
    assert!(choices(&mut dev, &c, T0 + 8).is_empty());
}

#[test]
fn the_choices_are_bounded_and_the_newest() {
    let (mut dev, _sk) = Device::create();
    let c = client("p");
    let ids: Vec<Id> = (0..MAX_CHOICES + 20).map(|_| Id::new()).collect();
    for (n, i) in ids.iter().enumerate() {
        let t = T0 + n as i64;
        let e = on_site(
            event(*i, AutofillAction::Picked, &c, t),
            &format!("s{}.com", n % 9),
        );
        dev.repo().record_autofill_event(e).unwrap();
        // A list shown between two choices, as in a browser.
        if n % 2 == 0 {
            dev.repo()
                .record_autofill_event(event(*i, AutofillAction::Shown, &c, t))
                .unwrap();
        }
    }
    let got = choices(&mut dev, &c, T0 + 1000);
    let newest: Vec<Id> = ids.iter().rev().take(MAX_CHOICES).copied().collect();
    assert_eq!(got, newest);
}

#[test]
fn an_app_is_a_site_of_its_own_and_can_be_forgotten() {
    let (mut dev, _sk) = Device::create();
    let c = ClientContext {
        browser: BrowserKind::DesktopApp,
        profile_id: None,
        profile_name: None,
    };
    let item = Id::new();
    let app = "macapp://com.tinyspeck.slackmacgap";
    let mut e = on_site(event(item, AutofillAction::Picked, &c, T0), app);
    e.source = EventSource::App;
    assert!(dev.repo().record_autofill_event(e).unwrap());
    let aff = dev.repo().autofill_affinity(app, &c, at(T0)).unwrap();
    assert!(aff[&item] > 0);
    // Choices without a profile are read too (the last pick on a site); no
    // environment is learned from them.
    assert_eq!(choices(&mut dev, &c, T0), [item]);
    // Listed for the user, unless its item is in a vault they hide.
    let sites = |dev: &mut Device, known: bool| {
        let s = dev.repo().autofill_history_sites(|i| known && i == item);
        s.unwrap().into_iter().collect::<Vec<_>>()
    };
    assert_eq!(sites(&mut dev, true), [app]);
    assert!(sites(&mut dev, false).is_empty());
    dev.repo().forget_site_usage(app).unwrap();
    assert!(sites(&mut dev, true).is_empty());
    assert!(choices(&mut dev, &c, T0).is_empty());
}
