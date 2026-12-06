//! A stored chain in the detail view: the hierarchy and each certificate's details.
use std::fmt::Write as _;

use ratatui::{
    style::Stylize,
    text::{Line, Span, Text},
    widgets::Row,
};

use super::{hierarchy_row, public_key_text, signature_line, weakness_lines, write_extensions};
use crate::certificate::{
    self, Summary,
    crl_check::{self, LoadedCrl},
    details::{Details, time_text},
    signature::{self, Signature},
};

/// A stored chain, with each certificate decoded and its signature checked once.
pub(super) struct ChainView {
    /// Original DER in leaf-first stored order.
    pub(super) certificates: Vec<Vec<u8>>,
    chain_warning: Option<&'static str>,
    pub(super) metadata: Vec<Option<Details>>,
    summaries: Vec<Option<Summary>>,
    /// Each certificate's signature checked with the next stored certificate,
    /// or with its own key when it is the last and self-issued. `None` when
    /// the issuer is not stored.
    pub(super) signatures: Vec<Option<Signature>>,
    /// The hierarchy labels, root first: each subject indented by its depth.
    labels: Vec<String>,
    /// Optional local CRL chosen for offline chain diagnostics.
    crl: Option<LoadedCrl>,
}

impl ChainView {
    pub(super) fn new(certificates: &[Vec<u8>], chain_warning: Option<&'static str>) -> Self {
        let metadata: Vec<_> = certificates
            .iter()
            .map(|der| Details::parse(der).ok())
            .collect();
        let signatures = (0..certificates.len())
            .map(|index| {
                let issuer = if index + 1 < certificates.len() {
                    index + 1
                } else if metadata[index]
                    .as_ref()
                    .is_some_and(|info| info.issuer == info.subject)
                {
                    index
                } else {
                    return None;
                };
                Some(signature::verify(
                    &certificates[index],
                    &certificates[issuer],
                ))
            })
            .collect();
        let labels = metadata
            .iter()
            .enumerate()
            .rev()
            .enumerate()
            .map(|(depth, (index, info))| {
                let mut label = "  ".repeat(depth.min(8));
                match info
                    .as_ref()
                    .map(|info| certificate::name_text(&info.subject))
                {
                    Some(subject) if !subject.is_empty() => label.push_str(&subject),
                    _ => {
                        write!(label, "Certificate {} (unreadable or unnamed)", index + 1).unwrap()
                    }
                }
                label
            })
            .collect();
        Self {
            certificates: certificates.to_vec(),
            chain_warning,
            metadata,
            summaries: certificates
                .iter()
                .map(|der| certificate::summarize(der))
                .collect(),
            signatures,
            labels,
            crl: None,
        }
    }

    pub(super) fn has_crl(&self) -> bool {
        self.crl.is_some()
    }

    pub(super) fn set_crl(&mut self, crl: Option<LoadedCrl>) {
        self.crl = crl;
    }

    pub(super) fn diagnostics(&self, now: i64) -> Text<'static> {
        use crate::certificate::diagnostics::{self, Status};
        let revocation_note = if self.crl.is_some() {
            "Trust: not checked. Revocation: offline check against chosen CRL only (not full validation)."
        } else {
            "Trust: not checked. Revocation: not checked."
        };
        let mut lines = vec![
            Line::from("Offline checks of the stored chain (leaf first)."),
            Line::from(revocation_note),
            Line::from(
                "Not full path validation: name constraints, policies, purpose and hostname are not checked.",
            ),
            Line::from(
                "Authority issuer/serial fields are not checked; key identifiers compare AKI/SKI only.",
            ),
            Line::from("No certificates are fetched; no system trust store is used."),
            Line::from(""),
        ];
        let push_finding = |lines: &mut Vec<Line<'static>>, finding: diagnostics::Finding| {
            let (tag, color) = match finding.status {
                Status::Info => ("CERTIFICATE", ratatui::style::Color::Reset),
                Status::Crl => ("CRL", ratatui::style::Color::Reset),
                Status::Pass => ("PASS", ratatui::style::Color::Green),
                Status::Problem => ("PROBLEM", ratatui::style::Color::Red),
                Status::Unknown => ("UNKNOWN", ratatui::style::Color::Yellow),
            };
            lines.push(Line::from(format!("[{tag}] {}", finding.message)).fg(color));
        };
        let revocation = if let Some(crl) = &self.crl {
            let report = crl_check::check(
                &self.certificates,
                &self.metadata,
                &self.signatures,
                crl,
                now,
            );
            for finding in report.crl_findings {
                push_finding(&mut lines, finding);
            }
            lines.push(Line::from(""));
            Some(report.per_certificate)
        } else {
            None
        };
        for finding in diagnostics::check(
            &self.metadata,
            &self.signatures,
            revocation.as_deref(),
            self.chain_warning,
            now,
        ) {
            push_finding(&mut lines, finding);
        }
        Text::from(lines)
    }

    /// The inclusive time window containing `now` during which no certificate
    /// in the chain (nor any loaded CRL) crosses a validity/update boundary.
    pub(super) fn diagnostics_window(&self, now: i64) -> std::ops::RangeInclusive<i64> {
        let mut from = i64::MIN;
        let mut until = i64::MAX;
        for info in self.metadata.iter().flatten() {
            let start = info.not_before.to_unix();
            let end = info.not_after.to_unix();
            if start > end {
                continue;
            }
            if now < start {
                until = until.min(start.saturating_sub(1));
            } else if now > end {
                from = from.max(end.saturating_add(1));
            } else {
                from = from.max(start);
                until = until.min(end);
            }
        }
        let window = from..=until;
        if let Some(crl) = &self.crl {
            crl_check::tighten_window(window, &crl.list, now)
        } else {
            window
        }
    }

    /// The hierarchy, root first, indented by depth.
    pub(super) fn hierarchy_rows(&self) -> Vec<Row<'_>> {
        (0..self.labels.len())
            .rev()
            .zip(&self.labels)
            .map(|(index, label)| {
                let weak = self.summaries[index]
                    .as_ref()
                    .is_some_and(|summary| !summary.weaknesses.is_empty());
                hierarchy_row(label.as_str(), weak, self.signatures[index])
            })
            .collect()
    }

    /// The detail text after the alias and type: any chain warning, then the
    /// certificate at `index`, if one is selected.
    pub(super) fn text(
        &self,
        mut text: String,
        index: Option<usize>,
        now: i64,
        fingerprint: &str,
    ) -> Text<'static> {
        if let Some(warning) = self.chain_warning {
            write!(text, "{warning}\n\n").unwrap();
        }
        let Some(index) = index else {
            text.push_str("No certificate is stored with this entry.");
            return Text::from(text);
        };
        let mut lines = Vec::new();
        if let Some(info) = &self.metadata[index] {
            let summary = self.summaries[index].as_ref();
            write!(
                text,
                "Version: {}\n\nSubject: {}\n\nIssuer: {}\n\nSerial Number (hex): {}\n\nSerial Number (dec): {}\n\nValid From: {}\n\n",
                info.version,
                certificate::name_text(&info.subject),
                certificate::name_text(&info.issuer),
                info.serial_hex,
                info.serial_decimal,
                time_text(&info.not_before),
            )
            .unwrap();
            lines.extend(Text::from(text).lines);
            let expiry = Span::raw(time_text(&info.not_after));
            lines.push(Line::from(vec![
                Span::raw("Valid Until: "),
                if info.not_after.to_unix() < now {
                    expiry.red()
                } else {
                    expiry
                },
            ]));
            lines.extend(
                Text::from(format!(
                    "\nPublic Key: {}\n\nSignature Algorithm: {}\n",
                    public_key_text(summary),
                    info.signature_algorithm,
                ))
                .lines,
            );
            lines.extend(weakness_lines(summary));
            lines.push(self.signature_line(index));
            text = "\n".into();
        } else {
            text.push_str("Certificate could not be decoded.\n\n");
        }
        text.push_str(fingerprint);
        if let Some(info) = &self.metadata[index] {
            write_extensions(&mut text, "Extensions", &info.extensions);
        }
        text.push_str(
            "Stored certificates only; signatures are checked within the chain, trust is not verified.",
        );
        if self.chain_warning.is_none()
            && self
                .metadata
                .last()
                .and_then(Option::as_ref)
                .is_some_and(|info| info.issuer != info.subject)
        {
            text.push_str("\nIssuer certificate is not stored in this chain.");
        }
        lines.extend(Text::from(text).lines);
        Text::from(lines)
    }

    /// The signature check of the certificate at `index`, naming the key it used.
    fn signature_line(&self, index: usize) -> Line<'static> {
        let Some(result) = self.signatures[index] else {
            return Line::from("Signature: not checked (the issuer certificate is not stored).");
        };
        let key = if index + 1 == self.metadata.len() {
            "its own public key (self-signed)".to_string()
        } else {
            let issuer = self.metadata[index + 1]
                .as_ref()
                .map(|info| certificate::name_text(&info.subject))
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| format!("certificate {}", index + 2));
            format!("the public key of {issuer}")
        };
        signature_line(result, &key)
    }
}
