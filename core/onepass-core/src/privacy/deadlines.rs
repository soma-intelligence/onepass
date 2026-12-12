//! Legal deadlines of a privacy request, from the day it was sent (spec 6.2): when to follow
//! up, when the outer limit falls. Business days skip Saturdays and Sundays only (public
//! holidays are ignored on purpose: a reminder a day early is harmless).

use time::{Date, Duration, Month, Weekday};

/// The law a request is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Law {
    /// GDPR (EU, UK GDPR): one calendar month, extendable by two with notice.
    Gdpr,
    /// California CCPA/CPRA: opt-out within 15 business days, deletion within 45 days,
    /// extendable once by 45.
    Ccpa,
    /// Another US state privacy law: 45 days, extendable by 45.
    UsState,
    /// Iowa: 90 days, extendable by 45.
    Iowa,
}

impl Law {
    pub fn id(self) -> &'static str {
        match self {
            Law::Gdpr => "gdpr",
            Law::Ccpa => "ccpa",
            Law::UsState => "us_state",
            Law::Iowa => "iowa",
        }
    }

    pub fn from_id(s: &str) -> Option<Law> {
        Some(match s {
            "gdpr" => Law::Gdpr,
            "ccpa" => Law::Ccpa,
            "us_state" => Law::UsState,
            "iowa" => Law::Iowa,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeadlineKind {
    /// CCPA: the opt-out of sale and sharing is due.
    OptOutDue,
    /// The answer is due: the day to follow up.
    ReplyDue,
    /// The latest an answer may come with a notified extension: then the complaint path.
    OuterLimit,
}

impl DeadlineKind {
    pub fn id(self) -> &'static str {
        match self {
            DeadlineKind::OptOutDue => "opt_out_due",
            DeadlineKind::ReplyDue => "reply_due",
            DeadlineKind::OuterLimit => "outer_limit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    pub kind: DeadlineKind,
    pub due: Date,
}

/// `months` calendar months after `d`: the same day, or the last day of a shorter month.
pub fn add_months(d: Date, months: u32) -> Date {
    let total = d.month() as i32 - 1 + months as i32;
    let year = d.year() + total / 12;
    let month = Month::try_from((total % 12 + 1) as u8).unwrap_or(Month::January);
    let last = time::util::days_in_month(month, year);
    Date::from_calendar_date(year, month, d.day().min(last)).unwrap_or(d)
}

/// `n` business days (Monday to Friday) after `d`.
pub fn add_business_days(d: Date, n: u32) -> Date {
    let mut out = d;
    let mut left = n;
    while left > 0 {
        out = out.next_day().unwrap_or(out);
        if !matches!(out.weekday(), Weekday::Saturday | Weekday::Sunday) {
            left -= 1;
        }
    }
    out
}

/// The deadlines of a request sent on `sent`, earliest first.
pub fn schedule(law: Law, sent: Date) -> Vec<Deadline> {
    let days = |n: i64| sent + Duration::days(n);
    let mut out = match law {
        Law::Gdpr => vec![
            Deadline {
                kind: DeadlineKind::ReplyDue,
                due: add_months(sent, 1),
            },
            Deadline {
                kind: DeadlineKind::OuterLimit,
                due: add_months(sent, 3),
            },
        ],
        Law::Ccpa => vec![
            Deadline {
                kind: DeadlineKind::OptOutDue,
                due: add_business_days(sent, 15),
            },
            Deadline {
                kind: DeadlineKind::ReplyDue,
                due: days(45),
            },
            Deadline {
                kind: DeadlineKind::OuterLimit,
                due: days(90),
            },
        ],
        Law::UsState => vec![
            Deadline {
                kind: DeadlineKind::ReplyDue,
                due: days(45),
            },
            Deadline {
                kind: DeadlineKind::OuterLimit,
                due: days(90),
            },
        ],
        Law::Iowa => vec![
            Deadline {
                kind: DeadlineKind::ReplyDue,
                due: days(90),
            },
            Deadline {
                kind: DeadlineKind::OuterLimit,
                due: days(135),
            },
        ],
    };
    out.sort_by_key(|d| (d.due, d.kind));
    out
}

/// The first deadline after `today` (inclusive), or `None` once every deadline passed.
pub fn next_after(law: Law, sent: Date, today: Date) -> Option<Deadline> {
    schedule(law, sent).into_iter().find(|d| d.due >= today)
}

/// Overdue: the answer is due and the request is still open.
pub fn overdue(law: Law, sent: Date, today: Date) -> bool {
    schedule(law, sent)
        .iter()
        .any(|d| d.kind == DeadlineKind::ReplyDue && d.due < today)
}
