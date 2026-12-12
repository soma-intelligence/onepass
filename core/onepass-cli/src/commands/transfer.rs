//! `onepass transfer open`: read a Cleon transfer frame (OP-18) on a
//! device without the app. The link comes on standard input, never on the
//! command line (other accounts can read process arguments).

use std::io::Read;

use clap::{Args, Subcommand};
use onepass_core::transfer_link::{OpenedFrame, open_frame};
use zeroize::Zeroizing;

use crate::session::{CliError, Ctx};

#[derive(Subcommand)]
pub enum TransferCmd {
    /// Open a transfer link read from standard input and print its items.
    Open(OpenArgs),
}

#[derive(Args)]
pub struct OpenArgs {
    /// Print passwords and codes too (masked otherwise).
    #[arg(long)]
    reveal: bool,
}

/// What `open` prints, as text: one block per item.
pub fn render(frame: &OpenedFrame, reveal: bool, now: i64) -> String {
    let mut out = String::new();
    if frame.count > 1 {
        out.push_str(&format!("part {} of {}\n", frame.index, frame.count));
    }
    if now > frame.expires_at {
        out.push_str("note: this code is more than 10 minutes old\n");
    }
    for item in &frame.items {
        out.push_str(&format!("\n{}\n", item.t));
        for url in &item.u {
            out.push_str(&format!("  url: {url}\n"));
        }
        for f in &item.f {
            let v = if f.c && !reveal { "********" } else { &f.v };
            out.push_str(&format!("  {}: {v}\n", f.l));
        }
        if !item.n.is_empty() {
            out.push_str(&format!("  notes: {}\n", item.n));
        }
    }
    out
}

pub fn run(ctx: &Ctx, c: TransferCmd) -> Result<(), CliError> {
    let TransferCmd::Open(a) = c;
    let mut input = Zeroizing::new(String::new());
    std::io::stdin()
        .take(16 * 1024)
        .read_to_string(&mut input)
        .map_err(|_| CliError::usage("could not read the link on standard input"))?;
    let frame = open_frame(input.trim())?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if ctx.json {
        let items: Vec<_> = frame
            .items
            .iter()
            .map(|i| {
                serde_json::json!({
                    "title": i.t,
                    "urls": i.u,
                    "notes": i.n,
                    "fields": i.f.iter().map(|f| serde_json::json!({
                        "label": f.l,
                        "value": if f.c && !a.reveal { "********" } else { f.v.as_str() },
                        "concealed": f.c,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        crate::out!(
            "{}",
            serde_json::json!({
                "index": frame.index,
                "count": frame.count,
                "expired": now > frame.expires_at,
                "items": items,
            })
        );
    } else {
        crate::out!("{}", render(&frame, a.reveal, now).trim_end());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onepass_core::transfer_link::{TransferField, TransferItem};

    fn frame() -> OpenedFrame {
        OpenedFrame {
            index: 1,
            count: 2,
            expires_at: 100,
            items: vec![TransferItem {
                t: "Banque".into(),
                f: vec![TransferField {
                    l: "password".into(),
                    v: "s3cret".into(),
                    c: true,
                }],
                u: vec!["https://bank.example".into()],
                n: String::new(),
            }],
        }
    }

    #[test]
    fn masks_unless_revealed() {
        let masked = render(&frame(), false, 0);
        assert!(masked.contains("part 1 of 2"));
        assert!(masked.contains("password: ********"));
        assert!(!masked.contains("s3cret"));
        assert!(render(&frame(), true, 0).contains("password: s3cret"));
        assert!(render(&frame(), false, 200).contains("more than 10 minutes"));
    }
}
