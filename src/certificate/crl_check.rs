//! Offline revocation checks of a stored certificate chain against a local CRL.
//! Does not perform network access, path building, or trust decisions.
use std::path::PathBuf;

use crown::asn1::{Reader, der};

use super::{
    details::{Details, time_text},
    diagnostics::{
        Finding, Status, constraints, extension, identifier, key_id, key_usage_bit, sequence,
    },
    extensions::{self, OID_AUTHORITY_KEY_ID, printable},
    signature::{self, Signature},
};
use crate::revocation_list::{self, List, Revoked};

const OID_CRL_NUMBER: &[u64] = &[2, 5, 29, 20];
const OID_REASON_CODE: &[u64] = &[2, 5, 29, 21];
const OID_DELTA_CRL_INDICATOR: &[u64] = &[2, 5, 29, 27];
const OID_ISSUING_DISTRIBUTION_POINT: &[u64] = &[2, 5, 29, 28];
const OID_CERTIFICATE_ISSUER: &[u64] = &[2, 5, 29, 29];
const OID_EXPIRED_CERTS_ON_CRL: &[u64] = &[2, 5, 29, 60];

/// A local certificate revocation list chosen for chain diagnostics.
#[derive(Debug, Clone)]
pub struct LoadedCrl {
    pub path: PathBuf,
    pub der: Vec<u8>,
    pub list: List,
}

#[derive(Default)]
struct IssuingDistributionPoint {
    has_distribution_point: bool,
    only_user_certs: bool,
    only_ca_certs: bool,
    only_some_reasons: bool,
    indirect_crl: bool,
    only_attribute_certs: bool,
}

fn add(out: &mut Vec<Finding>, status: Status, message: impl Into<String>) {
    out.push(Finding {
        status,
        message: message.into(),
    });
}

fn decode_der_bool(content: &[u8]) -> Result<bool, ()> {
    match content {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(()),
    }
}

fn parse_idp(value: &[u8]) -> Result<IssuingDistributionPoint, ()> {
    let mut reader = sequence(value)?;
    let mut idp = IssuingDistributionPoint::default();
    let mut next_min_tag: u32 = 0;
    while !reader.is_empty() {
        let (tag, content) = reader.read_tlv().map_err(|_| ())?;
        if tag.class != der::Class::ContextSpecific || tag.number < next_min_tag {
            return Err(());
        }
        match tag.number {
            0 if tag.constructed => {
                if content.is_empty() {
                    return Err(());
                }
                idp.has_distribution_point = true;
            }
            1 if !tag.constructed => idp.only_user_certs = decode_der_bool(content)?,
            2 if !tag.constructed => idp.only_ca_certs = decode_der_bool(content)?,
            3 if !tag.constructed => {
                // IMPLICIT BIT STRING: first byte is unused-bits count (0..=7).
                let (&unused, bits) = content.split_first().ok_or(())?;
                if unused > 7 || (bits.is_empty() && unused != 0) {
                    return Err(());
                }
                idp.only_some_reasons = true;
            }
            4 if !tag.constructed => idp.indirect_crl = decode_der_bool(content)?,
            5 if !tag.constructed => idp.only_attribute_certs = decode_der_bool(content)?,
            _ => return Err(()),
        }
        next_min_tag = tag.number + 1;
    }
    Ok(idp)
}

fn cert_label(index: usize, info: &Details) -> String {
    let subject = printable(&info.subject.to_string());
    if subject.is_empty() {
        format!("Certificate {}", index + 1)
    } else {
        format!("Certificate {} ({subject})", index + 1)
    }
}

/// Decodes the RFC 5280 Reason Code from a revoked entry's extensions.
/// Returns `Ok(None)` when absent, `Ok(Some(name))` when valid, or `Err(())` when malformed/duplicate.
fn entry_reason(entry: &Revoked) -> Result<Option<String>, ()> {
    let mut found = entry.extensions.iter().filter(|e| {
        e.oid
            .as_ref()
            .is_some_and(|oid| oid.matches(OID_REASON_CODE))
    });
    let Some(ext) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(());
    }
    extensions::reason_code_text(&ext.value)
        .map(Some)
        .map_err(|_| ())
}

fn is_ca_cert(info: &Details) -> Result<bool, ()> {
    match extension(&info.extensions, &[2, 5, 29, 19])? {
        Some(value) => Ok(constraints(value)?.0),
        None => Ok(false),
    }
}

/// Parses ITU-T X.509 `ExpiredCertsOnCRL` (`2.5.29.60`), whose syntax is a
/// single `GeneralizedTime` indicating the earliest `notAfter` of expired
/// revoked certificates retained on this CRL.
fn parse_expired_certs_on_crl(value: &[u8]) -> Result<i64, ()> {
    let mut reader = Reader::new(value);
    if reader.peek_tag().map_err(|_| ())? != der::GENERALIZED_TIME {
        return Err(());
    }
    let time = reader.read_time().map_err(|_| ())?;
    reader.expect_end().map_err(|_| ())?;
    Ok(time.to_unix())
}

/// Checks `certificates` (leaf first) against `crl` at UTC timestamp `now`.
/// Serial numbers are checked only when `crl`'s signature verifies with a
/// matching issuer certificate in the stored chain.
pub fn check(
    certificates: &[Vec<u8>],
    metadata: &[Option<Details>],
    signatures: &[Option<Signature>],
    crl: &LoadedCrl,
    now: i64,
) -> Vec<Finding> {
    use Status::*;
    let mut out = Vec::new();
    let list = &crl.list;
    let issuer_text = printable(&list.issuer.to_string());
    add(
        &mut out,
        Crl,
        format!(
            "File: {} (Issuer: {})",
            printable(&crl.path.display().to_string()),
            if issuer_text.is_empty() {
                "(unnamed)"
            } else {
                &issuer_text
            }
        ),
    );

    // Match candidate issuer certificates in the stored chain by subject Name.
    let candidates: Vec<(usize, &[u8])> = metadata
        .iter()
        .enumerate()
        .filter_map(|(index, info)| {
            let info = info.as_ref()?;
            (info.subject == list.issuer).then_some((index, certificates[index].as_slice()))
        })
        .collect();
    let candidate_ders: Vec<&[u8]> = candidates.iter().map(|(_, der)| *der).collect();

    let Some((selected_der, sig)) = revocation_list::select_issuer(&crl.der, &candidate_ders)
    else {
        let has_unreadable = metadata.iter().any(Option::is_none);
        add(
            &mut out,
            Unknown,
            if has_unreadable {
                "CRL signature: not checked (no decoded certificate in the stored chain matches the CRL issuer; undecodable certificate(s) present)."
            } else {
                "CRL signature: not checked (no matching issuer certificate in the stored chain)."
            },
        );
        add(
            &mut out,
            Unknown,
            "Serial numbers not checked because the CRL signature could not be verified.",
        );
        return out;
    };

    let issuer_idx = candidates
        .iter()
        .find(|(_, der)| std::ptr::eq(*der, selected_der))
        .expect("select_issuer returns one of the candidates")
        .0;
    let issuer_info = metadata[issuer_idx]
        .as_ref()
        .expect("selected candidate was decoded");
    let issuer_label = cert_label(issuer_idx, issuer_info);

    match sig {
        Signature::Verified => add(
            &mut out,
            Pass,
            format!(
                "CRL signature: verified with the public key of {issuer_label} (does not establish trust)."
            ),
        ),
        Signature::Failed(reason) => {
            add(
                &mut out,
                Problem,
                format!("CRL signature: does not verify with {issuer_label}: {reason}."),
            );
            add(
                &mut out,
                Unknown,
                "Serial numbers not checked because the CRL signature did not verify.",
            );
            return out;
        }
        Signature::Unchecked(reason) => {
            add(
                &mut out,
                Unknown,
                format!("CRL signature: not checked with {issuer_label} ({reason})."),
            );
            add(
                &mut out,
                Unknown,
                "Serial numbers not checked because the CRL signature could not be verified.",
            );
            return out;
        }
    }

    let mut caveats: Vec<&'static str> = Vec::new();

    // CRL AKI vs issuer certificate SKI.
    let crl_aki = extension(&list.extensions, OID_AUTHORITY_KEY_ID)
        .and_then(|v| v.map(|v| key_id(v, true)).unwrap_or(Ok(None)));
    let issuer_ski = identifier(issuer_info, false);
    match (crl_aki, issuer_ski) {
        (Ok(Some(a)), Ok(Some(b))) if a == b => {
            add(&mut out, Pass, "CRL key identifiers: AKI/SKI match.");
        }
        (Ok(Some(_)), Ok(Some(_))) => {
            add(
                &mut out,
                Problem,
                "CRL key identifiers: CRL AKI does not match issuer SKI.",
            );
            caveats.push("AKI/SKI conflict");
        }
        (Err(_), _) | (_, Err(_)) => {
            add(
                &mut out,
                Unknown,
                "CRL key identifiers: malformed or duplicate AKI/SKI extension.",
            );
            caveats.push("malformed or duplicate AKI/SKI");
        }
        _ => {
            add(&mut out, Unknown, "CRL key identifiers: AKI or SKI absent.");
        }
    }

    // Issuer certificate Key Usage cRLSign (bit 6).
    match extension(&issuer_info.extensions, &[2, 5, 29, 15])
        .and_then(|v| v.map(|v| key_usage_bit(v, 6)).transpose())
    {
        Ok(Some(true)) => add(
            &mut out,
            Pass,
            "CRL issuer Key Usage: CRL signing (cRLSign) permitted.",
        ),
        Ok(Some(false)) => {
            add(
                &mut out,
                Problem,
                "CRL issuer Key Usage: CRL signing (cRLSign) not permitted.",
            );
            caveats.push("issuer lacks cRLSign");
        }
        Ok(None) => add(
            &mut out,
            Unknown,
            "CRL issuer Key Usage: absent (no usage restriction declared).",
        ),
        Err(_) => {
            add(
                &mut out,
                Unknown,
                "CRL issuer Key Usage: malformed or duplicate extension.",
            );
            caveats.push("malformed issuer Key Usage");
        }
    }

    // CRL freshness: This Update / Next Update.
    let this_update = list.this_update.to_unix();
    match &list.next_update {
        Some(next) => {
            let next_unix = next.to_unix();
            if next_unix < this_update {
                add(
                    &mut out,
                    Problem,
                    "CRL freshness: invalid update interval (Next Update is before This Update).",
                );
                caveats.push("invalid CRL update interval");
            } else if now > next_unix {
                add(
                    &mut out,
                    Problem,
                    format!(
                        "CRL freshness: out of date (past Next Update {}).",
                        time_text(next)
                    ),
                );
                caveats.push("CRL is out of date");
            } else if now < this_update {
                add(
                    &mut out,
                    Problem,
                    format!(
                        "CRL freshness: not yet effective (before This Update {}).",
                        time_text(&list.this_update)
                    ),
                );
                caveats.push("CRL is not yet effective");
            } else {
                add(
                    &mut out,
                    Pass,
                    format!("CRL freshness: current (Next Update {}).", time_text(next)),
                );
            }
        }
        None => {
            if now < this_update {
                add(
                    &mut out,
                    Problem,
                    format!(
                        "CRL freshness: not yet effective (before This Update {}).",
                        time_text(&list.this_update)
                    ),
                );
                caveats.push("CRL is not yet effective");
            } else {
                add(
                    &mut out,
                    Unknown,
                    "CRL freshness: no Next Update specified.",
                );
                caveats.push("no Next Update");
            }
        }
    }

    // CRL scope and critical extensions.
    let has_malformed_crl_ext = list.extensions.iter().any(|e| e.oid.is_none());
    if has_malformed_crl_ext {
        add(
            &mut out,
            Unknown,
            "CRL extension: malformed extension; CRL scope may be incomplete.",
        );
        caveats.push("malformed CRL extension");
    }

    let is_delta = list.extensions.iter().any(|e| {
        e.oid
            .as_ref()
            .is_some_and(|oid| oid.matches(OID_DELTA_CRL_INDICATOR))
    });
    if is_delta {
        add(
            &mut out,
            Unknown,
            "CRL scope: Delta CRL (only lists changes since a base CRL; absence does not mean not revoked).",
        );
        caveats.push("Delta CRL");
    }

    let idp_exts: Vec<_> = list
        .extensions
        .iter()
        .filter(|e| {
            e.oid
                .as_ref()
                .is_some_and(|oid| oid.matches(OID_ISSUING_DISTRIBUTION_POINT))
        })
        .collect();
    let idp = match idp_exts.as_slice() {
        [] => IssuingDistributionPoint::default(),
        [only] => match parse_idp(&only.value) {
            Ok(parsed) => parsed,
            Err(()) => {
                add(
                    &mut out,
                    Unknown,
                    "CRL scope: malformed Issuing Distribution Point extension; serial numbers not checked.",
                );
                return out;
            }
        },
        _ => {
            add(
                &mut out,
                Unknown,
                "CRL scope: duplicate Issuing Distribution Point extension; serial numbers not checked.",
            );
            return out;
        }
    };

    let has_cert_issuer_entry_ext = list.revoked.iter().any(|entry| {
        entry.extensions.iter().any(|e| {
            e.oid
                .as_ref()
                .is_some_and(|oid| oid.matches(OID_CERTIFICATE_ISSUER))
        })
    });
    if idp.indirect_crl || has_cert_issuer_entry_ext {
        add(
            &mut out,
            Unknown,
            "CRL scope: indirect CRL (entries may belong to other issuers; serial numbers not checked).",
        );
        return out;
    }

    if idp.only_user_certs && idp.only_ca_certs {
        add(
            &mut out,
            Unknown,
            "CRL scope: contradictory Issuing Distribution Point (both user-only and CA-only).",
        );
        caveats.push("contradictory Issuing Distribution Point");
    } else if idp.only_user_certs {
        add(
            &mut out,
            Unknown,
            "CRL scope: Issuing Distribution Point covers end-entity certificates only.",
        );
    } else if idp.only_ca_certs {
        add(
            &mut out,
            Unknown,
            "CRL scope: Issuing Distribution Point covers CA certificates only.",
        );
    }
    if idp.only_attribute_certs {
        add(
            &mut out,
            Unknown,
            "CRL scope: Issuing Distribution Point covers attribute certificates only.",
        );
    }
    if idp.only_some_reasons {
        add(
            &mut out,
            Unknown,
            "CRL scope: Issuing Distribution Point covers only selected revocation reasons.",
        );
        caveats.push("partial reason scope");
    }
    if idp.has_distribution_point {
        add(
            &mut out,
            Unknown,
            "CRL scope: partitioned by Issuing Distribution Point (not matched against certificate distribution points).",
        );
        caveats.push("partitioned CRL");
    }

    for ext in &list.extensions {
        let Some(oid) = &ext.oid else {
            continue;
        };
        if ext.critical
            && ![
                OID_CRL_NUMBER,
                OID_AUTHORITY_KEY_ID,
                OID_DELTA_CRL_INDICATOR,
                OID_ISSUING_DISTRIBUTION_POINT,
            ]
            .iter()
            .any(|known| oid.matches(known))
        {
            add(
                &mut out,
                Unknown,
                format!("CRL critical extension {oid}: semantics not checked."),
            );
            caveats.push("unchecked critical CRL extension");
        }
    }

    // Deduplicate caveats while preserving order.
    let mut unique_caveats = Vec::new();
    for caveat in caveats {
        if !unique_caveats.contains(&caveat) {
            unique_caveats.push(caveat);
        }
    }

    // Optional ITU-T X.509 ExpiredCertsOnCRL (2.5.29.60): only establishes
    // retention of expired entries when present once with a valid GeneralizedTime.
    let expired_certs_retained_since = match extension(&list.extensions, OID_EXPIRED_CERTS_ON_CRL) {
        Ok(Some(value)) => parse_expired_certs_on_crl(value).ok(),
        Ok(None) | Err(()) => None,
    };

    // Check certificates issued by the verified CRL issuer.
    let mut checked_any = false;
    let mut reported_unreadable = false;
    for (cert_idx, info) in metadata.iter().enumerate() {
        if cert_idx == issuer_idx {
            continue;
        }
        let Some(cert) = info else {
            add(
                &mut out,
                Unknown,
                format!(
                    "Certificate {}: cannot decode certificate; serial number cannot be checked against CRL.",
                    cert_idx + 1
                ),
            );
            reported_unreadable = true;
            continue;
        };
        if cert.issuer != list.issuer {
            continue;
        }
        checked_any = true;
        let label = cert_label(cert_idx, cert);

        // Verify issuer/key identity between cert and the verified CRL issuer.
        if let (Ok(Some(a)), Ok(Some(b))) = (identifier(cert, true), identifier(issuer_info, false))
            && a != b
        {
            add(
                &mut out,
                Unknown,
                format!("{label}: AKI/SKI conflicts with CRL issuer; serial not checked."),
            );
            continue;
        }
        let cert_sig = if cert_idx + 1 == issuer_idx {
            signatures.get(cert_idx).copied().flatten()
        } else {
            Some(signature::verify(
                &certificates[cert_idx],
                &certificates[issuer_idx],
            ))
        };
        match cert_sig {
            Some(Signature::Verified) => {}
            Some(Signature::Failed(reason)) => {
                add(
                    &mut out,
                    Unknown,
                    format!(
                        "{label}: signature does not verify with CRL issuer's key ({reason}); serial not checked."
                    ),
                );
                continue;
            }
            Some(Signature::Unchecked(reason)) => {
                add(
                    &mut out,
                    Unknown,
                    format!(
                        "{label}: signature with CRL issuer could not be verified ({reason}); serial not checked."
                    ),
                );
                continue;
            }
            None => {
                add(
                    &mut out,
                    Unknown,
                    format!("{label}: issuer signature unavailable; serial not checked."),
                );
                continue;
            }
        }

        // Check IDP certificate-type scope.
        if idp.only_attribute_certs {
            add(
                &mut out,
                Unknown,
                format!(
                    "{label}, serial {}: outside CRL scope (CRL covers attribute certificates only).",
                    cert.serial_hex
                ),
            );
            continue;
        }
        if idp.only_user_certs && !idp.only_ca_certs {
            match is_ca_cert(cert) {
                Ok(true) => {
                    add(
                        &mut out,
                        Unknown,
                        format!(
                            "{label}, serial {}: outside CRL scope (CRL covers end-entity certificates only).",
                            cert.serial_hex
                        ),
                    );
                    continue;
                }
                Err(()) => {
                    add(
                        &mut out,
                        Unknown,
                        format!(
                            "{label}, serial {}: Basic Constraints malformed; cannot verify end-entity CRL scope.",
                            cert.serial_hex
                        ),
                    );
                    continue;
                }
                Ok(false) => {}
            }
        } else if idp.only_ca_certs && !idp.only_user_certs {
            match is_ca_cert(cert) {
                Ok(false) => {
                    add(
                        &mut out,
                        Unknown,
                        format!(
                            "{label}, serial {}: outside CRL scope (CRL covers CA certificates only).",
                            cert.serial_hex
                        ),
                    );
                    continue;
                }
                Err(()) => {
                    add(
                        &mut out,
                        Unknown,
                        format!(
                            "{label}, serial {}: Basic Constraints malformed; cannot verify CA CRL scope.",
                            cert.serial_hex
                        ),
                    );
                    continue;
                }
                Ok(true) => {}
            }
        }

        let matches: Vec<&Revoked> = list
            .revoked
            .iter()
            .filter(|entry| entry.serial == cert.serial_hex)
            .collect();
        if matches.is_empty() {
            let expired_before_crl = cert.not_after.to_unix() < this_update
                && !expired_certs_retained_since
                    .is_some_and(|since| cert.not_after.to_unix() >= since);
            let mut cert_caveats = unique_caveats.clone();
            if expired_before_crl {
                cert_caveats.push(
                    "certificate expired before CRL This Update; issuers may remove expired entries",
                );
            }
            if cert_caveats.is_empty() {
                add(
                    &mut out,
                    Pass,
                    format!(
                        "{label}, serial {}: not listed in this CRL.",
                        cert.serial_hex
                    ),
                );
            } else {
                add(
                    &mut out,
                    Unknown,
                    format!(
                        "{label}, serial {}: not listed in this CRL ({}).",
                        cert.serial_hex,
                        cert_caveats.join("; ")
                    ),
                );
            }
        } else {
            for entry in matches {
                let date = time_text(&entry.date);
                let reason = entry_reason(entry);
                let reason_text = match &reason {
                    Ok(Some(name)) => format!("reason: {name}"),
                    Ok(None) => "no reason given".into(),
                    Err(()) => "malformed or duplicate reason code".into(),
                };
                if reason.as_ref().ok().and_then(|r| r.as_deref()) == Some("removeFromCRL") {
                    add(
                        &mut out,
                        Unknown,
                        format!(
                            "{label}, serial {}: listed with removeFromCRL on {date} (check base CRL).",
                            cert.serial_hex
                        ),
                    );
                } else {
                    add(
                        &mut out,
                        Problem,
                        format!(
                            "{label}, serial {}: REVOKED on {date} ({reason_text}).",
                            cert.serial_hex
                        ),
                    );
                }
                for ext in &entry.extensions {
                    match &ext.oid {
                        None => add(
                            &mut out,
                            Unknown,
                            format!("{label}: revoked entry has a malformed extension."),
                        ),
                        Some(oid) if ext.critical && !oid.matches(OID_REASON_CODE) => add(
                            &mut out,
                            Unknown,
                            format!("{label}: revoked entry critical extension {oid} not checked."),
                        ),
                        _ => {}
                    }
                }
            }
        }
    }

    if !checked_any && !reported_unreadable {
        add(
            &mut out,
            Unknown,
            "No certificates in the stored chain were issued by this CRL's issuer.",
        );
    }

    out
}

/// Extends a diagnostics validity window `(from, until)` with the CRL's
/// `this_update` and `next_update` boundaries.
pub fn tighten_window(
    window: std::ops::RangeInclusive<i64>,
    list: &List,
    now: i64,
) -> std::ops::RangeInclusive<i64> {
    let mut from = *window.start();
    let mut until = *window.end();
    let start = list.this_update.to_unix();
    match &list.next_update {
        Some(next) => {
            let end = next.to_unix();
            if start <= end {
                if now < start {
                    until = until.min(start.saturating_sub(1));
                } else if now > end {
                    from = from.max(end.saturating_add(1));
                } else {
                    from = from.max(start);
                    until = until.min(end);
                }
            }
        }
        None => {
            if now < start {
                until = until.min(start.saturating_sub(1));
            } else {
                from = from.max(start);
            }
        }
    }
    from..=until
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        ed25519_certificate, ed25519_certificate_with_extensions, ski_extension,
    };
    use crown::{
        asn1::{Asn1Time, oid::ObjectIdentifier},
        ed25519,
        x509::name::Name,
    };

    fn ext(oid: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![der::oid(&ObjectIdentifier::new(oid).unwrap())];
        if critical {
            parts.push(der::boolean(true));
        }
        parts.push(der::octet_string(value));
        der::sequence(&parts.concat())
    }

    fn aki_ext(key_id: &[u8]) -> Vec<u8> {
        ext(
            OID_AUTHORITY_KEY_ID,
            false,
            &der::sequence(&der::implicit(0, false, key_id)),
        )
    }

    fn key_usage_ext(unused: u8, bits: &[u8]) -> Vec<u8> {
        ext(&[2, 5, 29, 15], true, &der::bit_string(unused, bits))
    }

    fn ca_bc_ext() -> Vec<u8> {
        ext(&[2, 5, 29, 19], true, &der::sequence(&der::boolean(true)))
    }

    fn reason_ext(code: u8) -> Vec<u8> {
        ext(
            OID_REASON_CODE,
            false,
            &der::tlv(der::Tag::universal(0x0a), &[code]),
        )
    }

    fn build_crl(
        issuer: &str,
        signer_key: u8,
        this_update: Asn1Time,
        next_update: Option<Asn1Time>,
        revoked: &[(i64, Asn1Time, Vec<Vec<u8>>)],
        extensions: &[Vec<u8>],
    ) -> LoadedCrl {
        let alg = der::sequence(&der::oid(
            &ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap(),
        ));
        let mut body = vec![
            der::integer_i64(1), // v2
            alg.clone(),
            Name::from_common_name(issuer).encode(),
            der::time(&this_update),
        ];
        if let Some(next) = &next_update {
            body.push(der::time(next));
        }
        if !revoked.is_empty() {
            let entries: Vec<Vec<u8>> = revoked
                .iter()
                .map(|(serial, date, exts)| {
                    let mut entry = vec![der::integer_i64(*serial), der::time(date)];
                    if !exts.is_empty() {
                        entry.push(der::sequence(&exts.concat()));
                    }
                    der::sequence(&entry.concat())
                })
                .collect();
            body.push(der::sequence(&entries.concat()));
        }
        if !extensions.is_empty() {
            body.push(der::explicit(0, &der::sequence(&extensions.concat())));
        }
        let tbs = der::sequence(&body.concat());
        let sig = ed25519::sign(&[signer_key; 32], &tbs);
        let der = der::sequence(&[tbs, alg, der::bit_string(0, &sig)].concat());
        let list = List::parse(&der).unwrap();
        LoadedCrl {
            path: PathBuf::from("ca.crl"),
            der,
            list,
        }
    }

    type ChainData = (Vec<Vec<u8>>, Vec<Option<Details>>, Vec<Option<Signature>>);

    fn make_chain(certs: Vec<Vec<u8>>) -> ChainData {
        let metadata: Vec<_> = certs.iter().map(|c| Details::parse(c).ok()).collect();
        let signatures = (0..certs.len())
            .map(|i| {
                let issuer = if i + 1 < certs.len() {
                    i + 1
                } else if metadata[i]
                    .as_ref()
                    .is_some_and(|info| info.issuer == info.subject)
                {
                    i
                } else {
                    return None;
                };
                Some(signature::verify(&certs[i], &certs[issuer]))
            })
            .collect();
        (certs, metadata, signatures)
    }

    fn has(findings: &[Finding], status: Status, text: &str) -> bool {
        findings
            .iter()
            .any(|f| f.status == status && f.message.contains(text))
    }

    #[test]
    fn verified_crl_reports_revoked_with_date_and_reason_and_not_listed() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 3600;
        let ca_ski = [0x11; 20];
        // keyCertSign (bit 5 = 0x04) | cRLSign (bit 6 = 0x02) = 0x06, 1 unused bit.
        let ca = ed25519_certificate_with_extensions(
            "ca",
            "ca",
            9,
            9,
            &[
                ca_bc_ext(),
                key_usage_ext(1, &[0x06]),
                ski_extension(&ca_ski),
            ],
        );
        let leaf_revoked =
            ed25519_certificate_with_extensions("leaf", "ca", 2, 9, &[aki_ext(&ca_ski)]);
        let leaf_good =
            ed25519_certificate_with_extensions("good", "ca", 3, 9, &[aki_ext(&ca_ski)]);

        let crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(2, t1, vec![reason_ext(1)])], // keyCompromise
            &[aki_ext(&ca_ski)],
        );

        let (certs, meta, sigs) = make_chain(vec![leaf_revoked, ca.clone()]);
        let report = check(&certs, &meta, &sigs, &crl, now);
        assert!(has(&report, Status::Crl, "File: ca.crl (Issuer: CN=ca)"));
        assert!(has(
            &report,
            Status::Pass,
            "CRL signature: verified with the public key of Certificate 2 (CN=ca)"
        ));
        assert!(has(
            &report,
            Status::Pass,
            "CRL key identifiers: AKI/SKI match"
        ));
        assert!(has(
            &report,
            Status::Pass,
            "CRL issuer Key Usage: CRL signing (cRLSign) permitted"
        ));
        assert!(has(&report, Status::Pass, "CRL freshness: current"));
        assert!(has(
            &report,
            Status::Problem,
            "Certificate 1 (CN=leaf), serial 0x02: REVOKED on 2026-01-01 00:00:00 UTC (reason: keyCompromise)."
        ));

        let (certs, meta, sigs) = make_chain(vec![leaf_good, ca]);
        let report = check(&certs, &meta, &sigs, &crl, now);
        assert!(has(
            &report,
            Status::Pass,
            "Certificate 1 (CN=good), serial 0x03: not listed in this CRL."
        ));
    }

    #[test]
    fn unverified_or_missing_issuer_crl_never_checks_serials() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;

        // CRL signed by wrong key (10 instead of 9), listing leaf serial 2.
        let bad_crl = build_crl("ca", 10, t1, Some(t2), &[(2, t1, vec![])], &[]);
        let leaf = ed25519_certificate("leaf", "ca", 2, 9);
        let ca = ed25519_certificate("ca", "ca", 9, 9);
        let (certs, meta, sigs) = make_chain(vec![leaf.clone(), ca]);
        let report = check(&certs, &meta, &sigs, &bad_crl, now);
        assert!(has(
            &report,
            Status::Problem,
            "CRL signature: does not verify"
        ));
        assert!(has(&report, Status::Unknown, "Serial numbers not checked"));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));

        // Incomplete chain: leaf only, CA missing.
        let good_crl = build_crl("ca", 9, t1, Some(t2), &[(2, t1, vec![])], &[]);
        let (certs, meta, sigs) = make_chain(vec![leaf]);
        let report = check(&certs, &meta, &sigs, &good_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "no matching issuer certificate in the stored chain"
        ));
        assert!(has(&report, Status::Unknown, "Serial numbers not checked"));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));
    }

    #[test]
    fn reports_stale_not_yet_effective_invalid_and_missing_next_update() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let leaf = ed25519_certificate("leaf", "ca", 3, 9);
        let ca = ed25519_certificate("ca", "ca", 9, 9);
        let (certs, meta, sigs) = make_chain(vec![leaf, ca]);

        let crl = build_crl("ca", 9, t1, Some(t2), &[], &[]);
        // Past Next Update:
        let stale = check(&certs, &meta, &sigs, &crl, t2.to_unix() + 1);
        assert!(has(
            &stale,
            Status::Problem,
            "out of date (past Next Update"
        ));
        assert!(has(
            &stale,
            Status::Unknown,
            "not listed in this CRL (CRL is out of date)"
        ));

        // Before This Update:
        let early = check(&certs, &meta, &sigs, &crl, t1.to_unix() - 1);
        assert!(has(&early, Status::Problem, "not yet effective"));

        // Next Update before This Update:
        let reversed = build_crl("ca", 9, t2, Some(t1), &[], &[]);
        let rev_report = check(&certs, &meta, &sigs, &reversed, t1.to_unix());
        assert!(has(&rev_report, Status::Problem, "invalid update interval"));

        // Missing Next Update:
        let no_next = build_crl("ca", 9, t1, None, &[], &[]);
        let no_next_report = check(&certs, &meta, &sigs, &no_next, t1.to_unix() + 10);
        assert!(has(
            &no_next_report,
            Status::Unknown,
            "no Next Update specified"
        ));
        assert!(has(
            &no_next_report,
            Status::Unknown,
            "not listed in this CRL (no Next Update)"
        ));
    }

    #[test]
    fn checks_issuer_key_identity_rollover_crlsign_and_malformed_chains() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;

        // Key rollover: two CAs named "ca" with keys 9 and 10; leaf issued by key 9, CRL signed by key 10.
        let ca_old =
            ed25519_certificate_with_extensions("ca", "ca", 9, 9, &[ski_extension(&[1; 20])]);
        let ca_new =
            ed25519_certificate_with_extensions("ca", "ca", 10, 10, &[ski_extension(&[2; 20])]);
        let leaf = ed25519_certificate_with_extensions("leaf", "ca", 2, 9, &[aki_ext(&[1; 20])]);
        let crl_new = build_crl(
            "ca",
            10,
            t1,
            Some(t2),
            &[(2, t1, vec![])],
            &[aki_ext(&[2; 20])],
        );
        let (certs, meta, sigs) = make_chain(vec![leaf, ca_old, ca_new]);
        let report = check(&certs, &meta, &sigs, &crl_new, now);
        assert!(has(&report, Status::Pass, "Certificate 3 (CN=ca)"));
        assert!(has(
            &report,
            Status::Unknown,
            "AKI/SKI conflicts with CRL issuer"
        ));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));

        // Issuer without cRLSign in Key Usage (only keyCertSign 0x04).
        let ca_no_crlsign = ed25519_certificate_with_extensions(
            "ca",
            "ca",
            9,
            9,
            &[ca_bc_ext(), key_usage_ext(2, &[0x04])],
        );
        let leaf_good = ed25519_certificate("leaf", "ca", 3, 9);
        let crl = build_crl("ca", 9, t1, Some(t2), &[], &[]);
        let (certs, meta, sigs) = make_chain(vec![leaf_good, ca_no_crlsign]);
        let report = check(&certs, &meta, &sigs, &crl, now);
        assert!(has(
            &report,
            Status::Problem,
            "CRL signing (cRLSign) not permitted"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (issuer lacks cRLSign)"
        ));

        // Undecodable certificate in chain alongside valid CA.
        let ca = ed25519_certificate("ca", "ca", 9, 9);
        let (certs, meta, sigs) = make_chain(vec![b"garbage".to_vec(), ca]);
        let report = check(&certs, &meta, &sigs, &crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Certificate 1: cannot decode certificate"
        ));
    }

    #[test]
    fn handles_delta_crl_idp_scope_and_critical_extensions() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;
        let ca = ed25519_certificate_with_extensions("ca", "ca", 9, 9, &[ca_bc_ext()]);
        let leaf = ed25519_certificate("leaf", "ca", 3, 9);
        let (certs, meta, sigs) = make_chain(vec![leaf.clone(), ca.clone()]);

        // Delta CRL with removeFromCRL entry.
        let delta_ext = ext(OID_DELTA_CRL_INDICATOR, true, &der::integer_i64(5));
        let delta_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(3, t1, vec![reason_ext(8)])], // removeFromCRL
            &[delta_ext],
        );
        let report = check(&certs, &meta, &sigs, &delta_crl, now);
        assert!(has(&report, Status::Unknown, "Delta CRL"));
        assert!(has(&report, Status::Unknown, "listed with removeFromCRL"));

        // Indirect CRL via IDP [4] TRUE.
        let indirect_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(4, false, &[0xff])),
        );
        let indirect_crl = build_crl("ca", 9, t1, Some(t2), &[(3, t1, vec![])], &[indirect_idp]);
        let report = check(&certs, &meta, &sigs, &indirect_crl, now);
        assert!(has(&report, Status::Unknown, "indirect CRL"));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));

        // IDP onlyContainsCACerts = TRUE excludes end-entity leaf.
        let ca_only_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(2, false, &[0xff])),
        );
        let ca_only_crl = build_crl("ca", 9, t1, Some(t2), &[], &[ca_only_idp]);
        let report = check(&certs, &meta, &sigs, &ca_only_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "outside CRL scope (CRL covers CA certificates only)"
        ));

        // Unknown critical CRL extension prevents clean PASS for non-listed cert.
        let unknown_crit = ext(&[2, 5, 29, 99], true, &der::null());
        let crit_crl = build_crl("ca", 9, t1, Some(t2), &[], &[unknown_crit]);
        let report = check(&certs, &meta, &sigs, &crit_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "CRL critical extension 2.5.29.99"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (unchecked critical CRL extension)"
        ));
    }

    #[test]
    fn tighten_window_tracks_crl_update_boundaries() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let crl = build_crl("ca", 9, t1, Some(t2), &[], &[]);

        let before = tighten_window(i64::MIN..=i64::MAX, &crl.list, t1.to_unix() - 10);
        assert_eq!(*before.end(), t1.to_unix() - 1);

        let during = tighten_window(i64::MIN..=i64::MAX, &crl.list, t1.to_unix() + 10);
        assert_eq!(*during.start(), t1.to_unix());
        assert_eq!(*during.end(), t2.to_unix());

        let after = tighten_window(i64::MIN..=i64::MAX, &crl.list, t2.to_unix() + 10);
        assert_eq!(*after.start(), t2.to_unix() + 1);
    }

    #[test]
    fn expired_unlisted_cert_reports_unknown_unless_retained_by_expired_certs_on_crl() {
        // ed25519_certificate inherits fixture_certificate_der() validity (notAfter 2036-10-09).
        let t1 = Asn1Time::new(2037, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2037, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;
        let ca = ed25519_certificate("ca", "ca", 9, 9);
        let leaf = ed25519_certificate("leaf", "ca", 3, 9);
        let (certs, meta, sigs) = make_chain(vec![leaf, ca]);

        // Absent from CRL without ExpiredCertsOnCRL -> UNKNOWN with explanation.
        let crl = build_crl("ca", 9, t1, Some(t2), &[], &[]);
        let report = check(&certs, &meta, &sigs, &crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "certificate expired before CRL This Update; issuers may remove expired entries"
        ));

        // Listed on CRL even though expired -> still PROBLEM (REVOKED).
        let revoked_crl = build_crl("ca", 9, t1, Some(t2), &[(3, t1, vec![])], &[]);
        let report = check(&certs, &meta, &sigs, &revoked_crl, now);
        assert!(has(&report, Status::Problem, "REVOKED on"));

        // Non-critical ExpiredCertsOnCRL covering notAfter (2036-01-01 <= 2036-10-09) -> PASS.
        let retained_ext = ext(
            OID_EXPIRED_CERTS_ON_CRL,
            false,
            &der::time(&Asn1Time::new(2036, 1, 1, 0, 0, 0, false).unwrap()),
        );
        let retained_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[],
            std::slice::from_ref(&retained_ext),
        );
        let report = check(&certs, &meta, &sigs, &retained_crl, now);
        assert!(has(
            &report,
            Status::Pass,
            "Certificate 1 (CN=leaf), serial 0x03: not listed in this CRL."
        ));

        // ExpiredCertsOnCRL later than cert notAfter (2036-12-01 > 2036-10-09) -> UNKNOWN.
        let later_ext = ext(
            OID_EXPIRED_CERTS_ON_CRL,
            false,
            &der::time(&Asn1Time::new(2036, 12, 1, 0, 0, 0, false).unwrap()),
        );
        let later_crl = build_crl("ca", 9, t1, Some(t2), &[], &[later_ext]);
        let report = check(&certs, &meta, &sigs, &later_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "certificate expired before CRL This Update; issuers may remove expired entries"
        ));

        // Malformed ExpiredCertsOnCRL (UTCTime instead of GeneralizedTime) -> UNKNOWN.
        let bad_time_ext = ext(
            OID_EXPIRED_CERTS_ON_CRL,
            false,
            &der::time(&Asn1Time::new(2036, 1, 1, 0, 0, 0, true).unwrap()),
        );
        let bad_crl = build_crl("ca", 9, t1, Some(t2), &[], &[bad_time_ext]);
        let report = check(&certs, &meta, &sigs, &bad_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "certificate expired before CRL This Update; issuers may remove expired entries"
        ));

        // Duplicate ExpiredCertsOnCRL -> UNKNOWN.
        let dup_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[],
            &[retained_ext.clone(), retained_ext],
        );
        let report = check(&certs, &meta, &sigs, &dup_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "certificate expired before CRL This Update; issuers may remove expired entries"
        ));

        // Critical ExpiredCertsOnCRL -> conservatively flagged as unchecked critical extension.
        let crit_ext = ext(
            OID_EXPIRED_CERTS_ON_CRL,
            true,
            &der::time(&Asn1Time::new(2036, 1, 1, 0, 0, 0, false).unwrap()),
        );
        let crit_crl = build_crl("ca", 9, t1, Some(t2), &[], &[crit_ext]);
        let report = check(&certs, &meta, &sigs, &crit_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (unchecked critical CRL extension)"
        ));
    }

    #[test]
    fn idp_scope_variants_and_basic_constraints_errors() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;

        let root = ed25519_certificate_with_extensions("root", "root", 9, 9, &[ca_bc_ext()]);
        let inter = ed25519_certificate_with_extensions("inter", "root", 5, 9, &[ca_bc_ext()]);
        let leaf = ed25519_certificate("leaf", "root", 3, 9);
        let bad_bc_leaf = ed25519_certificate_with_extensions(
            "bad-bc",
            "root",
            4,
            9,
            &[ext(&[2, 5, 29, 19], true, &der::null())],
        );

        // onlyContainsUserCerts = TRUE excludes CAs and allows end-entity certs.
        let user_only_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(1, false, &[0xff])),
        );
        let user_only_crl = build_crl("root", 9, t1, Some(t2), &[], &[user_only_idp]);
        let (certs, meta, sigs) = make_chain(vec![leaf.clone(), inter.clone(), root.clone()]);
        let report = check(&certs, &meta, &sigs, &user_only_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Issuing Distribution Point covers end-entity certificates only"
        ));
        assert!(has(
            &report,
            Status::Pass,
            "Certificate 1 (CN=leaf), serial 0x03: not listed in this CRL."
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "Certificate 2 (CN=inter), serial 0x05: outside CRL scope (CRL covers end-entity certificates only)."
        ));

        // Basic Constraints malformed in onlyContainsUserCerts branch.
        let (certs, meta, sigs) = make_chain(vec![bad_bc_leaf.clone(), root.clone()]);
        let report = check(&certs, &meta, &sigs, &user_only_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Basic Constraints malformed; cannot verify end-entity CRL scope."
        ));

        // Basic Constraints malformed in onlyContainsCACerts branch, and valid CA passes.
        let ca_only_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(2, false, &[0xff])),
        );
        let ca_only_crl = build_crl("root", 9, t1, Some(t2), &[], &[ca_only_idp]);
        let (certs, meta, sigs) = make_chain(vec![bad_bc_leaf, inter, root.clone()]);
        let report = check(&certs, &meta, &sigs, &ca_only_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Basic Constraints malformed; cannot verify CA CRL scope."
        ));
        assert!(has(
            &report,
            Status::Pass,
            "Certificate 2 (CN=inter), serial 0x05: not listed in this CRL."
        ));

        // onlySomeReasons makes unlisted UNKNOWN.
        let reasons_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(3, false, &[0, 0x80])),
        );
        let reasons_crl = build_crl("root", 9, t1, Some(t2), &[], &[reasons_idp]);
        let (certs, meta, sigs) = make_chain(vec![leaf.clone(), root.clone()]);
        let report = check(&certs, &meta, &sigs, &reasons_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Issuing Distribution Point covers only selected revocation reasons"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (partial reason scope)"
        ));

        // DistributionPointName [0] makes unlisted UNKNOWN.
        let dp_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::explicit(
                0,
                &der::implicit(
                    0,
                    true,
                    &der::implicit(6, false, b"http://example.invalid/crl"),
                ),
            )),
        );
        let dp_crl = build_crl("root", 9, t1, Some(t2), &[], &[dp_idp]);
        let report = check(&certs, &meta, &sigs, &dp_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "partitioned by Issuing Distribution Point"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (partitioned CRL)"
        ));

        // onlyContainsAttributeCerts puts X.509 certificates outside CRL scope.
        let attr_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(5, false, &[0xff])),
        );
        let attr_crl = build_crl("root", 9, t1, Some(t2), &[], &[attr_idp]);
        let report = check(&certs, &meta, &sigs, &attr_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "Issuing Distribution Point covers attribute certificates only"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "outside CRL scope (CRL covers attribute certificates only)"
        ));

        // Contradictory user-only and CA-only flags.
        let both_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(
                &[
                    der::implicit(1, false, &[0xff]),
                    der::implicit(2, false, &[0xff]),
                ]
                .concat(),
            ),
        );
        let both_crl = build_crl("root", 9, t1, Some(t2), &[], &[both_idp]);
        let report = check(&certs, &meta, &sigs, &both_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "contradictory Issuing Distribution Point (both user-only and CA-only)"
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "not listed in this CRL (contradictory Issuing Distribution Point)"
        ));
    }

    #[test]
    fn entry_cert_issuer_malformed_duplicate_idp_and_entry_extensions() {
        let t1 = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let t2 = Asn1Time::new(2026, 1, 31, 0, 0, 0, true).unwrap();
        let now = t1.to_unix() + 10;

        let ca = ed25519_certificate("ca", "ca", 9, 9);
        let leaf = ed25519_certificate("leaf", "ca", 3, 9);
        let (certs, meta, sigs) = make_chain(vec![leaf, ca]);

        // Entry Certificate Issuer (2.5.29.29) indicates indirect CRL even without IDP.
        let cert_issuer_ext = ext(
            OID_CERTIFICATE_ISSUER,
            true,
            &der::sequence(&der::explicit(4, &Name::from_common_name("other").encode())),
        );
        let indirect_entry_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(3, t1, vec![cert_issuer_ext])],
            &[],
        );
        let report = check(&certs, &meta, &sigs, &indirect_entry_crl, now);
        assert!(has(&report, Status::Unknown, "indirect CRL"));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));

        // Malformed Issuing Distribution Point (non-canonical boolean 0x01, empty [0], bad [3]).
        for bad_idp_val in [
            der::sequence(&der::implicit(1, false, &[0x01])),
            der::sequence(&der::implicit(0, true, &[])),
            der::sequence(&der::implicit(3, false, &[8, 0x00])),
            der::sequence(&der::implicit(9, false, &[0x00])),
            der::null(),
        ] {
            let bad_idp = ext(OID_ISSUING_DISTRIBUTION_POINT, true, &bad_idp_val);
            let crl = build_crl("ca", 9, t1, Some(t2), &[(3, t1, vec![])], &[bad_idp]);
            let report = check(&certs, &meta, &sigs, &crl, now);
            assert!(has(
                &report,
                Status::Unknown,
                "malformed Issuing Distribution Point extension; serial numbers not checked"
            ));
            assert!(!report.iter().any(|f| f.message.contains("REVOKED")));
        }

        // Duplicate Issuing Distribution Point.
        let ok_idp = ext(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &der::sequence(&der::implicit(1, false, &[0x00])),
        );
        let dup_idp_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(3, t1, vec![])],
            &[ok_idp.clone(), ok_idp],
        );
        let report = check(&certs, &meta, &sigs, &dup_idp_crl, now);
        assert!(has(
            &report,
            Status::Unknown,
            "duplicate Issuing Distribution Point extension; serial numbers not checked"
        ));
        assert!(!report.iter().any(|f| f.message.contains("REVOKED")));

        // Malformed reason code and unknown critical entry extension.
        let bad_reason = ext(OID_REASON_CODE, false, &der::integer_i64(1));
        let unknown_entry_crit = ext(&[2, 5, 29, 98], true, &der::null());
        let malformed_entry_ext = der::null();
        let entry_ext_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(
                3,
                t1,
                vec![bad_reason, unknown_entry_crit, malformed_entry_ext],
            )],
            &[],
        );
        let report = check(&certs, &meta, &sigs, &entry_ext_crl, now);
        assert!(has(
            &report,
            Status::Problem,
            "REVOKED on 2026-01-01 00:00:00 UTC (malformed or duplicate reason code)."
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "revoked entry critical extension 2.5.29.98 not checked."
        ));
        assert!(has(
            &report,
            Status::Unknown,
            "revoked entry has a malformed extension."
        ));

        // Duplicate reason code on revoked entry.
        let dup_reason_crl = build_crl(
            "ca",
            9,
            t1,
            Some(t2),
            &[(3, t1, vec![reason_ext(1), reason_ext(4)])],
            &[],
        );
        let report = check(&certs, &meta, &sigs, &dup_reason_crl, now);
        assert!(has(
            &report,
            Status::Problem,
            "REVOKED on 2026-01-01 00:00:00 UTC (malformed or duplicate reason code)."
        ));
    }
}
