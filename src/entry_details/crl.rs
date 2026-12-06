//! A certificate revocation list in the detail view, shown in place of a
//! hierarchy.
use std::fmt::Write as _;

use ratatui::{
    text::{Line, Text},
    widgets::Row,
};

use super::{hierarchy_row, signature_line, write_extensions, write_section};
use crate::{
    certificate::{
        self,
        details::{self, time_text},
        extensions,
        signature::Signature,
    },
    revocation_list::{self, List},
};

/// A revocation list, decoded once, with its signature checked when an issuer
/// certificate is available.
pub(super) struct CrlView {
    pub(super) der: Vec<u8>,
    /// `None` when the list cannot be decoded.
    list: Option<List>,
    /// Checked with the available issuer certificate, or `None` when none is
    /// available. Only a list whose details can be shown is checked, so the
    /// hierarchy tag and the details always agree.
    signature: Option<Signature>,
    /// The issuer certificate's display subject when checked.
    issuer_subject: Option<String>,
    /// The hierarchy label, cached once so drawing does not re-format the issuer DN.
    label: String,
}

impl CrlView {
    pub(super) fn new(der: &[u8], issuers: &[Vec<u8>]) -> Self {
        let list = List::parse(der).ok();
        let (signature, issuer_subject) = match &list {
            Some(list) if !issuers.is_empty() => {
                let candidates: Vec<&[u8]> = issuers.iter().map(Vec::as_slice).collect();
                match revocation_list::select_issuer(der, &candidates) {
                    Some((issuer_der, sig)) => {
                        let subject = details::Details::parse(issuer_der)
                            .ok()
                            .map(|info| certificate::name_text(&info.subject))
                            .filter(|name| !name.is_empty())
                            .or_else(|| {
                                let name = certificate::name_text(&list.issuer);
                                (!name.is_empty()).then_some(name)
                            });
                        (Some(sig), subject)
                    }
                    None => (None, None),
                }
            }
            _ => (None, None),
        };
        let label = list
            .as_ref()
            .map(|list| certificate::name_text(&list.issuer))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "Revocation list (unreadable or unnamed)".into());
        Self {
            der: der.to_vec(),
            list,
            signature,
            issuer_subject,
            label,
        }
    }

    /// The list's only hierarchy row.
    pub(super) fn hierarchy_row(&self) -> Row<'_> {
        hierarchy_row(self.label.as_str(), false, self.signature)
    }

    /// The signature check line, naming the issuer certificate's key when checked.
    fn signature_line(&self) -> Line<'static> {
        let Some(result) = self.signature else {
            return Line::from("Signature: not checked (the issuer certificate is not available).");
        };
        let key = match &self.issuer_subject {
            Some(subject) => format!("the public key of {subject}"),
            None => "the issuer certificate's public key".into(),
        };
        signature_line(result, &key)
    }

    /// The detail text after the alias and type.
    pub(super) fn text(&self, mut text: String, fingerprint: &str) -> Text<'static> {
        let Some(list) = &self.list else {
            text.push_str("Revocation list could not be decoded.\n\n");
            text.push_str(fingerprint);
            return Text::from(text);
        };
        let mut lines = Vec::new();
        let _ = write!(
            text,
            "Version: {}\n\nIssuer: {}\n\nThis Update: {}\n\nNext Update: {}\n\nSignature Algorithm: {}\n",
            list.version,
            certificate::name_text(&list.issuer),
            time_text(&list.this_update),
            list.next_update
                .as_ref()
                .map_or_else(|| "None".into(), time_text),
            list.signature_algorithm,
        );
        lines.extend(Text::from(text).lines);
        lines.push(self.signature_line());
        text = "\n".into();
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
        lines.extend(Text::from(text).lines);
        Text::from(lines)
    }
}
