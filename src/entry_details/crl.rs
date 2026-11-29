//! A certificate revocation list in the detail view, shown in place of a
//! hierarchy.
use ratatui::{text::Text, widgets::Row};

use super::{hierarchy_row, write_extensions, write_section};
use crate::{
    certificate::{self, details::time_text, extensions},
    revocation_list::List,
};
use std::fmt::Write as _;

/// A revocation list, decoded once.
pub(super) struct CrlView {
    pub(super) der: Vec<u8>,
    /// `None` when the list cannot be decoded.
    list: Option<List>,
    /// The hierarchy label, cached once so drawing does not re-format the issuer DN.
    label: String,
}

impl CrlView {
    pub(super) fn new(der: &[u8]) -> Self {
        let list = List::parse(der).ok();
        let label = list
            .as_ref()
            .map(|list| certificate::name_text(&list.issuer))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "Revocation list (unreadable or unnamed)".into());
        Self {
            der: der.to_vec(),
            list,
            label,
        }
    }

    /// The list's only hierarchy row. Its signature is not checked.
    pub(super) fn hierarchy_row(&self) -> Row<'_> {
        hierarchy_row(self.label.as_str(), false, None)
    }

    /// The detail text after the alias and type.
    pub(super) fn text(&self, mut text: String, fingerprint: &str) -> Text<'static> {
        let Some(list) = &self.list else {
            text.push_str("Revocation list could not be decoded.\n\n");
            text.push_str(fingerprint);
            return Text::from(text);
        };
        let _ = write!(
            text,
            "Version: {}\n\nIssuer: {}\n\nThis Update: {}\n\nNext Update: {}\n\nSignature Algorithm: {}\nSignature: not checked (the issuer's certificate is not part of a revocation list).\n\n",
            list.version,
            certificate::name_text(&list.issuer),
            time_text(&list.this_update),
            list.next_update
                .as_ref()
                .map_or_else(|| "None".into(), time_text),
            list.signature_algorithm,
        );
        text.push_str(fingerprint);
        write_extensions(&mut text, "Extensions", &list.extensions);
        let revoked = list.revoked.iter().map(|entry| {
            let mut lines = vec![format!("Revoked: {}", time_text(&entry.date))];
            lines.extend(entry.extensions.iter().map(|extension| {
                let name = extension
                    .oid
                    .as_ref()
                    .and_then(extensions::name)
                    .map_or_else(|| extension.title(), Into::into);
                format!("{name}: {}", extension.lines.join(", "))
            }));
            (format!("Serial Number: {}", entry.serial), lines)
        });
        write_section(
            &mut text,
            format_args!("Revoked certificates ({})", list.revoked.len()),
            revoked,
        );
        text.push_str(
            "Whether the list is current, and whether its issuer is trusted, is not checked.",
        );
        Text::from(text)
    }
}
