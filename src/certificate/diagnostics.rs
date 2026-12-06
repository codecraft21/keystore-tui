//! Bounded, offline checks of the stored path, not RFC 5280 path validation.
use crown::asn1::{Reader, der};

use super::{details::Details, extensions::printable, signature::Signature};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Info,
    Crl,
    Pass,
    Problem,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub status: Status,
    pub message: String,
}

/// Explicit per-certificate revocation result: a mandatory primary status
/// finding (`REVOKED`, `NOT REVOKED`, or `UNKNOWN`) plus optional detail notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRevocation {
    pub status: Finding,
    pub notes: Vec<Finding>,
}

impl CertificateRevocation {
    pub fn new(status: Status, message: impl Into<String>) -> Self {
        Self {
            status: Finding {
                status,
                message: message.into(),
            },
            notes: Vec::new(),
        }
    }

    pub fn push_note(&mut self, status: Status, message: impl Into<String>) {
        self.notes.push(Finding {
            status,
            message: message.into(),
        });
    }

    fn extend_into(&self, out: &mut Vec<Finding>) {
        out.push(self.status.clone());
        out.extend(self.notes.iter().cloned());
    }
}

fn add(out: &mut Vec<Finding>, status: Status, message: impl Into<String>) {
    out.push(Finding {
        status,
        message: message.into(),
    });
}

/// Missing is distinct from malformed or duplicate. Never interpret display text.
pub(super) fn extension<'a>(
    extensions: &'a [super::extensions::Extension],
    oid: &[u64],
) -> Result<Option<&'a [u8]>, ()> {
    let mut found = extensions
        .iter()
        .filter(|e| e.oid.as_ref().is_some_and(|id| id.matches(oid)));
    let value = found.next().map(|e| e.value.as_slice());
    if found.next().is_some() || extensions.iter().any(|e| e.oid.is_none()) {
        Err(())
    } else {
        Ok(value)
    }
}

pub(super) fn sequence(value: &[u8]) -> Result<Reader<'_>, ()> {
    let mut reader = Reader::new(value);
    let result = reader.read_sequence().map_err(|_| ())?;
    reader.expect_end().map_err(|_| ())?;
    Ok(result)
}

pub(super) fn constraints(value: &[u8]) -> Result<(bool, Option<i64>), ()> {
    let mut reader = sequence(value)?;
    let ca = if !reader.is_empty() && reader.peek_tag().map_err(|_| ())? == der::BOOLEAN {
        reader.read_boolean().map_err(|_| ())?
    } else {
        false
    };
    let length = if reader.is_empty() {
        None
    } else {
        Some(reader.read_integer_i64().map_err(|_| ())?)
    };
    reader.expect_end().map_err(|_| ())?;
    if length.is_some_and(|n| n < 0 || !ca) {
        return Err(());
    }
    Ok((ca, length))
}

/// Whether bit `bit` (MSB-first, as in X.509 Key Usage) is asserted in a BIT STRING extension.
pub(super) fn key_usage_bit(value: &[u8], bit: usize) -> Result<bool, ()> {
    let mut reader = Reader::new(value);
    let (unused, bits) = reader.read_bit_string().map_err(|_| ())?;
    reader.expect_end().map_err(|_| ())?;
    if unused > 7 || bits.is_empty() {
        return Err(());
    }
    let bit_count = bits
        .len()
        .checked_mul(8)
        .and_then(|total| total.checked_sub(usize::from(unused)))
        .ok_or(())?;
    Ok(bit_count > bit && (bits[bit / 8] & (0x80 >> (bit % 8))) != 0)
}

fn signing_usage(value: &[u8]) -> Result<bool, ()> {
    // keyCertSign is bit 5 (0x04 in byte 0), which requires at least 6 bits.
    key_usage_bit(value, 5)
}

pub(super) fn key_id(value: &[u8], authority: bool) -> Result<Option<&[u8]>, ()> {
    if !authority {
        let mut reader = Reader::new(value);
        let id = reader.read_octet_string().map_err(|_| ())?;
        reader.expect_end().map_err(|_| ())?;
        return if id.is_empty() { Err(()) } else { Ok(Some(id)) };
    }
    let mut reader = sequence(value)?;
    let mut id = None;
    let mut seen: u8 = 0;
    while !reader.is_empty() {
        let (tag, value) = reader.read_tlv().map_err(|_| ())?;
        let bit = if tag == der::Tag::context(0) {
            1
        } else if tag == der::Tag::context_constructed(1) {
            2
        } else if tag == der::Tag::context(2) {
            4
        } else {
            return Err(());
        };
        if seen & bit != 0 || value.is_empty() {
            return Err(());
        }
        seen |= bit;
        if bit == 1 {
            id = Some(value);
        }
    }
    Ok(id)
}

pub(super) fn identifier(info: &Details, authority: bool) -> Result<Option<&[u8]>, ()> {
    extension(
        &info.extensions,
        if authority {
            &[2, 5, 29, 35]
        } else {
            &[2, 5, 29, 14]
        },
    )?
    .map(|value| key_id(value, authority))
    .unwrap_or(Ok(None))
}

/// Report each stored certificate, leaf first. No network or trust-store access.
pub fn check(
    metadata: &[Option<Details>],
    signatures: &[Option<Signature>],
    revocation: Option<&[CertificateRevocation]>,
    warning: Option<&str>,
    now: i64,
) -> Vec<Finding> {
    use Status::*;
    let mut out = Vec::new();
    if let Some(warning) = warning {
        add(&mut out, Unknown, warning);
    }
    if metadata.is_empty() {
        add(&mut out, Unknown, "No certificates are stored.");
    }
    for (index, info) in metadata.iter().enumerate() {
        let label = format!("Certificate {}", index + 1);
        let Some(info) = info else {
            add(
                &mut out,
                Unknown,
                format!("{label}: cannot decode certificate; checks unavailable."),
            );
            if let Some(entry) = revocation.and_then(|r| r.get(index)) {
                entry.extend_into(&mut out);
            } else {
                add(
                    &mut out,
                    Unknown,
                    "Revocation: UNKNOWN (cannot decode certificate).",
                );
            }
            continue;
        };
        add(
            &mut out,
            Info,
            format!("{label}: {}", printable(&info.subject.to_string())),
        );
        let validity = if info.not_before.to_unix() > info.not_after.to_unix() {
            (Problem, "Validity: invalid interval.")
        } else if now < info.not_before.to_unix() {
            (Problem, "Validity: not yet valid.")
        } else if now > info.not_after.to_unix() {
            (Problem, "Validity: expired.")
        } else {
            (Pass, "Validity: within validity period.")
        };
        add(&mut out, validity.0, validity.1);
        match signatures.get(index).copied().flatten() {
            Some(Signature::Verified) => add(
                &mut out,
                Pass,
                "Signature: verified (does not establish trust).",
            ),
            Some(Signature::Failed(reason)) => {
                add(&mut out, Problem, format!("Signature: {reason}."))
            }
            Some(Signature::Unchecked(reason)) => {
                add(&mut out, Unknown, format!("Signature: {reason}."))
            }
            None => add(&mut out, Unknown, "Signature: issuer unavailable."),
        }
        match revocation {
            None => add(
                &mut out,
                Unknown,
                "Revocation: UNKNOWN (no revocation list supplied).",
            ),
            Some(rev) => match rev.get(index) {
                Some(entry) => entry.extend_into(&mut out),
                None => add(
                    &mut out,
                    Unknown,
                    "Revocation: UNKNOWN (revocation status unavailable).",
                ),
            },
        }
        match metadata.get(index + 1) {
            Some(Some(issuer)) => {
                add(
                    &mut out,
                    if info.issuer == issuer.subject {
                        Pass
                    } else {
                        Problem
                    },
                    if info.issuer == issuer.subject {
                        "Issuer name: matches next stored certificate."
                    } else {
                        "Issuer name: does not match next stored certificate."
                    },
                );
                match (identifier(info, true), identifier(issuer, false)) {
                    (Ok(Some(a)), Ok(Some(b))) => add(
                        &mut out,
                        if a == b { Pass } else { Problem },
                        if a == b {
                            "Issuer key identifiers: match."
                        } else {
                            "Issuer key identifiers: AKI/SKI conflict."
                        },
                    ),
                    (Err(_), _) | (_, Err(_)) => add(
                        &mut out,
                        Unknown,
                        "Issuer key identifiers: malformed or duplicate extension.",
                    ),
                    _ => add(
                        &mut out,
                        Unknown,
                        "Issuer key identifiers: AKI or SKI absent.",
                    ),
                }
            }
            Some(None) => add(
                &mut out,
                Unknown,
                "Issuer relationship: next certificate cannot be decoded.",
            ),
            None if info.issuer == info.subject => add(
                &mut out,
                Unknown,
                "Chain endpoint: self-issued; trust not checked.",
            ),
            None => add(
                &mut out,
                Unknown,
                "Issuer certificate: missing from stored chain.",
            ),
        }
        // Only certificates acting as issuers need CA constraints. The target
        // (index 0) is excluded from pathLen, as are self-issued intermediates.
        if index > 0 {
            match extension(&info.extensions, &[2, 5, 29, 19])
                .and_then(|v| v.map(constraints).transpose())
            {
                Ok(Some((true, limit))) => {
                    add(&mut out, Pass, "Basic Constraints: issuer is a CA.");
                    if let Some(limit) = limit {
                        if metadata[1..index].iter().any(Option::is_none) {
                            add(
                                &mut out,
                                Unknown,
                                "Path length: an intermediate cannot be decoded.",
                            );
                        } else {
                            let count = metadata[1..index]
                                .iter()
                                .flatten()
                                .filter(|c| c.subject != c.issuer)
                                .count();
                            add(
                                &mut out,
                                if count as u64 > limit as u64 {
                                    Problem
                                } else {
                                    Pass
                                },
                                format!(
                                    "Path length: {count} non-self-issued intermediates; limit {limit}."
                                ),
                            );
                        }
                    }
                }
                Ok(_) => add(
                    &mut out,
                    Problem,
                    "Basic Constraints: issuer lacks CA status.",
                ),
                Err(_) => add(
                    &mut out,
                    Unknown,
                    "Basic Constraints: malformed or duplicate extension.",
                ),
            }
            match extension(&info.extensions, &[2, 5, 29, 15])
                .and_then(|v| v.map(signing_usage).transpose())
            {
                Ok(Some(true)) => add(&mut out, Pass, "Key Usage: certificate signing permitted."),
                Ok(Some(false)) => add(
                    &mut out,
                    Problem,
                    "Key Usage: certificate signing not permitted.",
                ),
                Ok(None) => add(
                    &mut out,
                    Unknown,
                    "Key Usage: absent (no usage restriction declared).",
                ),
                Err(_) => add(
                    &mut out,
                    Unknown,
                    "Key Usage: malformed or duplicate extension.",
                ),
            }
        }
        for ext in &info.extensions {
            let Some(oid) = &ext.oid else {
                add(
                    &mut out,
                    Unknown,
                    "Malformed extension: additional checks unavailable.",
                );
                continue;
            };
            // Only issuer Basic Constraints and Key Usage have their complete
            // semantics checked here. Decoding an extension does not validate it.
            if ext.critical && !(index > 0 && [15, 19].iter().any(|n| oid.matches(&[2, 5, 29, *n])))
            {
                add(
                    &mut out,
                    Unknown,
                    format!("Critical extension {oid}: semantics not fully checked."),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::metadata_certificate;
    use crown::asn1::oid::ObjectIdentifier;

    fn ext(n: u64, value: &[u8]) -> Vec<u8> {
        der::sequence(
            &[
                der::oid(&ObjectIdentifier::new(&[2, 5, 29, n]).unwrap()),
                der::octet_string(value),
            ]
            .concat(),
        )
    }
    fn cert(subject: &str, issuer: &str, extensions: &[Vec<u8>]) -> Option<Details> {
        Some(Details::parse(&metadata_certificate(subject, issuer, &[1], extensions)).unwrap())
    }
    fn ca(limit: i64) -> Vec<Vec<u8>> {
        vec![
            ext(
                19,
                &der::sequence(&[der::boolean(true), der::integer_i64(limit)].concat()),
            ),
            ext(15, &der::bit_string(2, &[4])),
        ]
    }
    fn has(findings: &[Finding], status: Status, text: &str) -> bool {
        findings
            .iter()
            .any(|f| f.status == status && f.message.contains(text))
    }
    fn run(chain: &[Option<Details>]) -> Vec<Finding> {
        check(
            chain,
            &vec![Some(Signature::Verified); chain.len()],
            None,
            None,
            chain.iter().flatten().next().unwrap().not_before.to_unix(),
        )
    }

    #[test]
    fn valid_chain_and_inclusive_validity_boundaries() {
        let chain = vec![
            cert("leaf", "ca", &[]),
            cert("ca", "root", &ca(0)),
            cert("root", "root", &ca(1)),
        ];
        let report = run(&chain);
        assert!(!report.iter().any(|f| f.status == Status::Problem));
        assert!(has(
            &report,
            Status::Pass,
            "1 non-self-issued intermediates; limit 1"
        ));
        let info = chain[0].as_ref().unwrap();
        for time in [info.not_before.to_unix(), info.not_after.to_unix()] {
            assert!(has(
                &check(&chain, &[], None, None, time),
                Status::Pass,
                "within validity period"
            ));
        }
        assert!(has(
            &check(&chain, &[], None, None, info.not_before.to_unix() - 1),
            Status::Problem,
            "not yet valid"
        ));
        assert!(has(
            &check(&chain, &[], None, None, info.not_after.to_unix() + 1),
            Status::Problem,
            "expired"
        ));
    }

    #[test]
    fn checks_all_members_constraints_and_self_issued_path_length() {
        let mut chain = vec![
            cert("leaf", "ca", &[]),
            cert("ca", "root", &ca(0)),
            cert("root", "root", &ca(0)),
        ];
        assert!(has(
            &run(&chain),
            Status::Problem,
            "1 non-self-issued intermediates; limit 0"
        ));
        chain[1] = cert("root", "root", &ca(0));
        assert!(has(
            &run(&chain),
            Status::Pass,
            "0 non-self-issued intermediates; limit 0"
        ));
        chain[1] = cert(
            "ca",
            "root",
            &[
                ext(19, &der::sequence(&[])),
                ext(15, &der::bit_string(7, &[0x80])),
            ],
        );
        let report = run(&chain);
        assert!(has(&report, Status::Problem, "lacks CA status"));
        assert!(has(&report, Status::Problem, "signing not permitted"));
        chain[1].as_mut().unwrap().not_after = chain[0].as_ref().unwrap().not_before;
        let time = chain[0].as_ref().unwrap().not_before.to_unix() + 1;
        assert!(has(
            &check(&chain, &[], None, None, time),
            Status::Problem,
            "expired"
        ));
    }

    #[test]
    fn issuer_names_identifiers_and_missing_issuers() {
        let aki = ext(35, &der::sequence(&der::implicit(0, false, &[1])));
        let ski = ext(14, &der::octet_string(&[2]));
        let chain = vec![cert("leaf", "wrong", &[aki]), cert("ca", "root", &[ski])];
        let report = run(&chain);
        assert!(has(&report, Status::Problem, "does not match"));
        assert!(has(&report, Status::Problem, "AKI/SKI conflict"));
        assert!(has(&report, Status::Unknown, "missing from stored chain"));
        let matched = vec![
            cert(
                "leaf",
                "ca",
                &[ext(35, &der::sequence(&der::implicit(0, false, &[2])))],
            ),
            chain[1].clone(),
        ];
        assert!(has(&run(&matched), Status::Pass, "identifiers: match"));
    }

    #[test]
    fn malformed_duplicate_and_unsupported_checks_remain_unknown() {
        let duplicate = ca(0)[0].clone();
        let chain = vec![
            cert("leaf", "ca", &[ext(35, &[0xff])]),
            cert(
                "ca",
                "ca",
                &[duplicate.clone(), duplicate, ext(15, &[0xff])],
            ),
        ];
        let report = run(&chain);
        for text in [
            "Basic Constraints: malformed",
            "Key Usage: malformed",
            "identifiers: malformed",
        ] {
            assert!(has(&report, Status::Unknown, text));
        }
        let mut chain = chain;
        chain[1] = None;
        assert!(has(
            &run(&chain),
            Status::Unknown,
            "next certificate cannot be decoded"
        ));
        let report = check(
            &chain,
            &[Some(Signature::Unchecked("unsupported algorithm"))],
            None,
            Some("cycle"),
            0,
        );
        assert!(has(&report, Status::Unknown, "unsupported algorithm"));
        assert!(has(&report, Status::Unknown, "cycle"));
        assert!(has(
            &check(
                &chain,
                &[Some(Signature::Failed("bad signature"))],
                None,
                None,
                0
            ),
            Status::Problem,
            "bad signature"
        ));
        assert!(has(
            &check(&[], &[], None, None, 0),
            Status::Unknown,
            "No certificates"
        ));
    }

    #[test]
    fn unsupported_critical_extensions_and_unreadable_path_are_unknown() {
        let critical = der::sequence(
            &[
                der::oid(&ObjectIdentifier::new(&[2, 5, 29, 30]).unwrap()),
                der::boolean(true),
                der::octet_string(&der::sequence(&[])),
            ]
            .concat(),
        );
        let chain = vec![
            cert("leaf", "ca", &[critical]),
            None,
            cert("root", "root", &ca(0)),
        ];
        let report = run(&chain);
        assert!(has(
            &report,
            Status::Unknown,
            "Critical extension 2.5.29.30"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "Path length: an intermediate cannot be decoded"
        ));
    }

    #[test]
    fn strict_constraint_decoding_rejects_invalid_and_trailing_data() {
        for value in [
            der::sequence(&[der::boolean(true), der::integer_i64(-1)].concat()),
            der::sequence(&der::integer_i64(1)),
            [der::sequence(&der::boolean(true)), vec![0]].concat(),
        ] {
            assert!(constraints(&value).is_err());
        }
        let valid = der::sequence(&[der::boolean(true), der::integer_i64(0)].concat());
        for end in 0..valid.len() {
            assert!(constraints(&valid[..end]).is_err());
        }
        assert!(signing_usage(&[3, 2, 8, 0]).is_err());
        assert!(signing_usage(&[3, 1, 0]).is_err());
        assert!(signing_usage(&[3, 1, 1]).is_err());
        // Bit 5 (0x04) is valid with 2 unused bits (6 bits total),
        // but falls in the unused padding with 3 or more unused bits.
        assert_eq!(signing_usage(&der::bit_string(2, &[0x04])), Ok(true));
        assert_eq!(signing_usage(&der::bit_string(3, &[0x04])), Ok(false));
        assert_eq!(signing_usage(&der::bit_string(7, &[0x84])), Ok(false));
        assert_eq!(signing_usage(&der::bit_string(7, &[0x04, 0x00])), Ok(true));
        assert!(key_id(&[der::octet_string(&[1]), vec![0]].concat(), false).is_err());
        assert_eq!(
            key_id(&der::octet_string(&[1, 2]), false),
            Ok(Some(&[1, 2][..]))
        );
        assert!(key_id(&der::octet_string(&[]), false).is_err());
        let full_aki = der::sequence(
            &[
                der::implicit(0, false, &[1, 2]),
                der::implicit(1, true, &[3]),
                der::implicit(2, false, &[4]),
            ]
            .concat(),
        );
        assert_eq!(key_id(&full_aki, true), Ok(Some(&[1, 2][..])));
        let no_key_id =
            der::sequence(&[der::implicit(1, true, &[3]), der::implicit(2, false, &[4])].concat());
        assert_eq!(key_id(&no_key_id, true), Ok(None));
        for bad in [
            der::sequence(&[der::implicit(0, false, &[1]), der::implicit(0, false, &[2])].concat()),
            der::sequence(&der::implicit(0, false, &[])),
            der::sequence(&der::implicit(3, false, &[1])),
        ] {
            assert!(key_id(&bad, true).is_err());
        }
    }

    #[test]
    fn every_certificate_reports_revocation_status_with_and_without_crl() {
        let chain = vec![cert("leaf", "ca", &[]), None, cert("root", "root", &ca(0))];
        let time = chain[0].as_ref().unwrap().not_before.to_unix();

        // Without a CRL, every decoded cert gets UNKNOWN (no revocation list supplied)
        // and undecodable certs get UNKNOWN (cannot decode certificate).
        let no_crl = check(&chain, &[], None, None, time);
        let rev_lines: Vec<&Finding> = no_crl
            .iter()
            .filter(|f| f.message.starts_with("Revocation: "))
            .collect();
        assert_eq!(rev_lines.len(), 3);
        assert_eq!(rev_lines[0].status, Status::Unknown);
        assert_eq!(
            rev_lines[0].message,
            "Revocation: UNKNOWN (no revocation list supplied)."
        );
        assert_eq!(rev_lines[1].status, Status::Unknown);
        assert_eq!(
            rev_lines[1].message,
            "Revocation: UNKNOWN (cannot decode certificate)."
        );
        assert_eq!(rev_lines[2].status, Status::Unknown);
        assert_eq!(
            rev_lines[2].message,
            "Revocation: UNKNOWN (no revocation list supplied)."
        );

        // With explicit per-certificate revocation findings, each cert renders its own status.
        let mut first = CertificateRevocation::new(
            Status::Problem,
            "Revocation: REVOKED (serial 0x01) on 2026-01-01 00:00:00 UTC (reason: keyCompromise).",
        );
        first.push_note(
            Status::Unknown,
            "Revocation: revoked entry has a malformed extension.",
        );
        let per_cert = vec![
            first,
            CertificateRevocation::new(
                Status::Unknown,
                "Revocation: UNKNOWN (cannot decode certificate).",
            ),
            CertificateRevocation::new(
                Status::Pass,
                "Revocation: NOT REVOKED (serial 0x02 not listed in this CRL).",
            ),
        ];
        let with_crl = check(&chain, &[], Some(&per_cert), None, time);
        let rev_lines: Vec<&Finding> = with_crl
            .iter()
            .filter(|f| f.message.starts_with("Revocation: "))
            .collect();
        assert_eq!(rev_lines.len(), 4);
        assert_eq!(rev_lines[0].status, Status::Problem);
        assert!(rev_lines[0].message.contains("REVOKED"));
        assert_eq!(rev_lines[1].status, Status::Unknown);
        assert!(rev_lines[1].message.contains("malformed extension"));
        assert_eq!(rev_lines[2].status, Status::Unknown);
        assert!(rev_lines[2].message.contains("UNKNOWN"));
        assert_eq!(rev_lines[3].status, Status::Pass);
        assert!(rev_lines[3].message.contains("NOT REVOKED"));

        // When a CRL report is supplied but shorter than the chain, missing entries
        // report status unavailable rather than misleadingly claiming no CRL was supplied.
        let short_report = check(&chain, &[], Some(&[]), None, time);
        let short_rev: Vec<&Finding> = short_report
            .iter()
            .filter(|f| f.message.starts_with("Revocation: "))
            .collect();
        assert_eq!(short_rev.len(), 3);
        assert_eq!(
            short_rev[0].message,
            "Revocation: UNKNOWN (revocation status unavailable)."
        );
        assert_eq!(
            short_rev[1].message,
            "Revocation: UNKNOWN (cannot decode certificate)."
        );
        assert_eq!(
            short_rev[2].message,
            "Revocation: UNKNOWN (revocation status unavailable)."
        );
        assert!(
            !short_report
                .iter()
                .any(|f| f.message.contains("no revocation list supplied"))
        );
    }
}
