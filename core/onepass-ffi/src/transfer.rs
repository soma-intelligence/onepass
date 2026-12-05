//! Wireless transfer to a device outside the Apple ecosystem (OP-18) over
//! the UniFFI surface: the frame links to show as QR codes for the chosen
//! items. The links carry the items (encrypted, key included): Swift shows
//! them as QR codes and drops them.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use onepass_core::transfer_link::{DEFAULT_BASE, seal_frames, transfer_item};

use crate::convert::parse_id;
use crate::error::OnePassError;
use crate::session::Session;

#[uniffi::export]
impl Session {
    /// The frame links for the items `item_ids` (any vault this session
    /// reads), in the order given, to show one QR code each.
    pub fn transfer_frames(&self, item_ids: Vec<String>) -> Result<Vec<String>, OnePassError> {
        let wanted = item_ids
            .iter()
            .map(|s| parse_id(s))
            .collect::<Result<Vec<_>, _>>()?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.with(|repo| {
            let mut found = Vec::with_capacity(wanted.len());
            let vaults = repo.vaults()?;
            let mut all = Vec::new();
            for v in &vaults {
                all.extend(repo.items(v)?);
            }
            for id in &wanted {
                let item = all
                    .iter()
                    .find(|i| i.id == *id && i.trashed_at.is_none())
                    .ok_or(OnePassError::NotFound)?;
                found.push(transfer_item(item));
            }
            Ok(seal_frames(&found, DEFAULT_BASE, now)?
                .into_iter()
                .map(|l| l.to_string())
                .collect())
        })
    }
}
