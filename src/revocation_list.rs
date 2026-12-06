//! X.509 certificate revocation lists (CRLs), read for inspection and offline
//! signature verification. Whether a list is current or trusted is not checked.
use std::borrow::Cow;

use crown::{
    asn1::{Asn1Time, Reader, der, oid::ObjectIdentifier},
    error::{CryptoError, CryptoResult},
    x509::{algorithm::AlgorithmIdentifier, name::Name},
};

use crate::certificate::{
    details::{self, serial_text, signature_name},
    extensions::{self, Extension},
    name_alias,
    signature::{self, Signature},
};

pub const KIND: &str = "Revocation list";

/// The PEM label of a revocation list.
pub const PEM_LABEL: &str = "X509 CRL";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    pub version: i64,
    pub issuer: Name,
    pub this_update: Asn1Time,
    pub next_update: Option<Asn1Time>,
    pub signature_algorithm: Cow<'static, str>,
    /// The list's own extensions, such as its number.
    pub extensions: Vec<Extension>,
    /// The revoked certificates, in list order.
    pub revoked: Vec<Revoked>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// The serial number in hex, as certificates show theirs.
    pub serial: String,
    pub date: Asn1Time,
    /// The entry's extensions, such as the reason.
    pub extensions: Vec<Extension>,
}

struct Header<'a> {
    version: i64,
    issuer: Name,
    this_update: Asn1Time,
    next_update: Option<Asn1Time>,
    signature_oid: ObjectIdentifier,
    tbs_rest: Reader<'a>,
}

fn parse_header(encoding: &[u8]) -> CryptoResult<Header<'_>> {
    let mut reader = Reader::new(encoding);
    let mut list = reader.read_sequence()?;
    reader.expect_end()?;
    let mut tbs = list.read_sequence()?;
    let signature_oid = AlgorithmIdentifier::parse(&mut list)?.oid;
    list.read_bit_string()?;
    list.expect_end()?;

    // The stored value plus one, as for certificates; omitted means v1.
    let version = if !tbs.is_empty() && tbs.peek_tag()? == der::INTEGER {
        tbs.read_integer_i64()?
            .checked_add(1)
            .ok_or(CryptoError::StrError("invalid revocation list version"))?
    } else {
        1
    };
    AlgorithmIdentifier::parse(&mut tbs)?;
    let issuer = Name::parse(&mut tbs)?;
    let this_update = tbs.read_time()?;
    let next_update =
        if !tbs.is_empty() && matches!(tbs.peek_tag()?, der::UTC_TIME | der::GENERALIZED_TIME) {
            Some(tbs.read_time()?)
        } else {
            None
        };
    Ok(Header {
        version,
        issuer,
        this_update,
        next_update,
        signature_oid,
        tbs_rest: tbs,
    })
}

impl List {
    pub fn parse(encoding: &[u8]) -> CryptoResult<Self> {
        let mut header = parse_header(encoding)?;
        let tbs = &mut header.tbs_rest;
        let mut revoked = Vec::new();
        if !tbs.is_empty() && tbs.peek_tag()? == der::SEQUENCE {
            let mut entries = tbs.read_sequence()?;
            while !entries.is_empty() {
                let mut entry = entries.read_sequence()?;
                let serial = entry.read_expected(der::INTEGER)?;
                if serial.is_empty() {
                    return Err(CryptoError::StrError("empty revoked certificate serial"));
                }
                let date = entry.read_time()?;
                let mut entry_extensions = Vec::new();
                if !entry.is_empty() {
                    let mut exts = entry.read_sequence()?;
                    while !exts.is_empty() {
                        // A malformed extension is described, not fatal to the list.
                        entry_extensions.push(Extension::parse(exts.read_raw_tlv()?));
                    }
                }
                entry.expect_end()?;
                revoked.push(Revoked {
                    serial: serial_text(serial, true),
                    date,
                    extensions: entry_extensions,
                });
            }
        }
        let mut extensions = Vec::new();
        if !tbs.is_empty() && tbs.peek_tag()? == der::Tag::context_constructed(0) {
            let mut explicit = tbs.read_explicit(0)?;
            let mut exts = explicit.read_sequence()?;
            explicit.expect_end()?;
            while !exts.is_empty() {
                // A malformed extension is described, not fatal to the list.
                extensions.push(Extension::parse(exts.read_raw_tlv()?));
            }
        }
        tbs.expect_end()?;
        Ok(Self {
            version: header.version,
            issuer: header.issuer,
            this_update: header.this_update,
            next_update: header.next_update,
            signature_algorithm: signature_name(&header.signature_oid),
            extensions,
            revoked,
        })
    }
}

/// The Authority Key Identifier's `keyIdentifier` bytes, if present and
/// unambiguously encoded. Skips `revokedCertificates` without decoding
/// individual entries.
pub(crate) fn authority_key_id(encoding: &[u8]) -> Option<Vec<u8>> {
    let mut header = parse_header(encoding).ok()?;
    let tbs = &mut header.tbs_rest;
    if !tbs.is_empty() && tbs.peek_tag().ok()? == der::SEQUENCE {
        tbs.read_raw_tlv().ok()?;
    }
    if !tbs.is_empty() && tbs.peek_tag().ok()? == der::Tag::context_constructed(0) {
        let mut explicit = tbs.read_explicit(0).ok()?;
        let mut exts = explicit.read_sequence().ok()?;
        explicit.expect_end().ok()?;
        let mut found = None;
        while !exts.is_empty() {
            let raw = exts.read_raw_tlv().ok()?;
            let Ok((oid, _, value)) = extensions::fields(raw) else {
                continue;
            };
            if oid.matches(extensions::OID_AUTHORITY_KEY_ID) {
                if found.is_some() {
                    return None;
                }
                found = Some(extensions::authority_key_id_bytes(value)?.to_vec());
            }
        }
        return found;
    }
    None
}

/// Selects the issuer certificate for `crl` from `candidates` whose subject
/// already matches the CRL's issuer name, and returns it paired with its
/// signature verification result.
///
/// When several candidates share the issuer name, prefers those whose Subject
/// Key Identifier matches the CRL's Authority Key Identifier, then one whose
/// key verifies the CRL's signature, falling back to the first candidate so a
/// bad or unchecked signature is still reported. Each candidate is verified at
/// most once.
pub(crate) fn select_issuer<'a>(
    crl: &[u8],
    candidates: &[&'a [u8]],
) -> Option<(&'a [u8], Signature)> {
    match candidates {
        [] => None,
        [only] => Some((*only, signature::verify_crl(crl, only))),
        many => {
            let narrowed: Vec<&'a [u8]> = if let Some(aki) = authority_key_id(crl) {
                let matched: Vec<_> = many
                    .iter()
                    .copied()
                    .filter(|cert| details::subject_key_id(cert).as_deref() == Some(aki.as_slice()))
                    .collect();
                if matched.is_empty() {
                    many.to_vec()
                } else {
                    matched
                }
            } else {
                many.to_vec()
            };
            let mut first = None;
            for &cert in &narrowed {
                let sig = signature::verify_crl(crl, cert);
                if sig == Signature::Verified {
                    return Some((cert, sig));
                }
                if first.is_none() {
                    first = Some((cert, sig));
                }
            }
            first
        }
    }
}

/// Validates a CRL's outer structure and header and returns its issuer without
/// decoding the revoked certificate list or extensions.
pub(crate) fn parse_issuer(encoding: &[u8]) -> CryptoResult<Name> {
    let mut header = parse_header(encoding)?;
    let tbs = &mut header.tbs_rest;
    if !tbs.is_empty() && tbs.peek_tag()? == der::SEQUENCE {
        tbs.read_raw_tlv()?;
    }
    if !tbs.is_empty() && tbs.peek_tag()? == der::Tag::context_constructed(0) {
        tbs.read_raw_tlv()?;
    }
    tbs.expect_end()?;
    Ok(header.issuer)
}

/// The issuer's common name, else its whole name, if either is non-empty.
pub fn issuer_name(encoding: &[u8]) -> Option<String> {
    parse_issuer(encoding)
        .ok()
        .and_then(|issuer| name_alias(&issuer))
}

/// Reads a single certificate revocation list from PEM (`X509 CRL`) or DER bytes.
/// Non-CRL PEM blocks (such as certificates in a combined PEM file) are ignored.
pub(crate) fn parse_file(data: &[u8]) -> Result<(Vec<u8>, List), &'static str> {
    if crate::certificate_file::is_pem(data) {
        let text = std::str::from_utf8(data).map_err(|_| "PEM file is not valid UTF-8 text")?;
        let blocks = crown::asn1::pem::parse(text).map_err(|_| "malformed PEM block")?;
        let mut crls = blocks
            .into_iter()
            .filter(|block| block.label == PEM_LABEL)
            .map(|block| block.data);
        let Some(der) = crls.next() else {
            return Err("the file does not contain a revocation list");
        };
        if crls.next().is_some() {
            return Err(
                "the file contains multiple revocation lists; choose a file with one revocation list",
            );
        }
        let list = List::parse(&der).map_err(|_| "the revocation list could not be decoded")?;
        Ok((der, list))
    } else {
        let list =
            List::parse(data).map_err(|_| "the file is not a valid certificate revocation list")?;
        Ok((data.to_vec(), list))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{certificate::details::time_text, test_support::ed25519_crl};

    #[test]
    fn a_list_shows_its_issuer_updates_number_and_revoked_serials() {
        let der = ed25519_crl();
        let list = List::parse(&der).unwrap();
        assert_eq!(list.version, 2);
        assert_eq!(list.issuer.to_string(), "CN=ca");
        assert_eq!(time_text(&list.this_update), "2026-01-01 00:00:00 UTC");
        assert_eq!(
            list.next_update.as_ref().map(time_text).as_deref(),
            Some("2026-01-31 00:00:00 UTC")
        );
        assert_eq!(list.signature_algorithm, "Ed25519");
        let shown: Vec<_> = list
            .extensions
            .iter()
            .map(|extension| (extension.title(), extension.lines.clone()))
            .collect();
        assert_eq!(shown[0].0, "Authority Key Identifier (2.5.29.35)");
        assert_eq!(
            shown[1],
            ("CRL Number (2.5.29.20)".into(), vec!["7".into()])
        );
        assert_eq!(list.revoked.len(), 2);
        assert_eq!(list.revoked[0].serial, "0x01A4");
        assert_eq!(list.revoked[0].date, list.this_update);
        assert_eq!(
            list.revoked[0].extensions[0].title(),
            "Reason Code (2.5.29.21)"
        );
        assert_eq!(list.revoked[0].extensions[0].lines, ["keyCompromise"]);
        assert_eq!(list.revoked[1].serial, "0x0F");
        assert!(list.revoked[1].extensions.is_empty());
        assert_eq!(issuer_name(&der).as_deref(), Some("ca"));
        assert_eq!(issuer_name(b"junk"), None);
        assert!(List::parse(&der[..der.len() - 1]).is_err());
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(List::parse(&trailing).is_err());
    }

    #[test]
    fn parses_minimal_v1_crl_and_tolerates_malformed_extensions_and_negative_serials() {
        use crown::asn1::oid::{self, ObjectIdentifier};

        let ed25519 =
            der::algorithm_identifier(&ObjectIdentifier::new(oid::OID_ED25519).unwrap(), None);
        let sha256_ecdsa = der::algorithm_identifier(
            &ObjectIdentifier::new(oid::OID_ECDSA_WITH_SHA256).unwrap(),
            None,
        );
        let this_update = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();

        // Minimal v1 CRL: omits version, nextUpdate, revokedCertificates, and crlExtensions.
        let minimal_tbs = der::sequence(
            &[
                ed25519.clone(),
                Name::from_common_name("minimal-ca").encode(),
                der::time(&this_update),
            ]
            .concat(),
        );
        let minimal =
            der::sequence(&[minimal_tbs, ed25519.clone(), der::bit_string(0, &[1, 2, 3])].concat());
        let parsed = List::parse(&minimal).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.issuer.to_string(), "CN=minimal-ca");
        assert_eq!(parsed.this_update, this_update);
        assert_eq!(parsed.next_update, None);
        assert_eq!(parsed.signature_algorithm, "Ed25519");
        assert!(parsed.revoked.is_empty());
        assert!(parsed.extensions.is_empty());

        // v2 CRL with negative revoked serial, malformed entry & CRL extensions,
        // and outer signatureAlgorithm differing from inner TBS signature.
        let malformed_ext = der::sequence(&der::null());
        let revoked_entry = der::sequence(
            &[
                der::tlv(der::INTEGER, &[0xff]), // Negative serial -1.
                der::time(&this_update),
                der::sequence(&malformed_ext),
            ]
            .concat(),
        );
        let tbs = der::sequence(
            &[
                der::integer_i64(1), // v2
                ed25519,             // inner signature
                Name::from_common_name("ca").encode(),
                der::time(&this_update),
                der::sequence(&revoked_entry),
                der::explicit(0, &der::sequence(&malformed_ext)),
            ]
            .concat(),
        );
        let crl = der::sequence(&[tbs, sha256_ecdsa, der::bit_string(0, &[1, 2, 3])].concat());
        let parsed = List::parse(&crl).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.signature_algorithm, "SHA-256 with ECDSA");
        assert_eq!(parsed.revoked.len(), 1);
        assert_eq!(parsed.revoked[0].serial, "-0x01");
        assert_eq!(
            parsed.revoked[0].extensions[0].title(),
            "Malformed extension"
        );
        assert_eq!(parsed.extensions[0].title(), "Malformed extension");
        assert_eq!(issuer_name(&minimal).as_deref(), Some("minimal-ca"));
        assert_eq!(issuer_name(&crl).as_deref(), Some("ca"));
        let mut trailing = crl.clone();
        trailing.push(0);
        assert_eq!(issuer_name(&trailing), None);
        assert_eq!(
            issuer_name(crate::test_support::fixture_certificate_der()),
            None
        );
        assert_eq!(issuer_name(crate::test_support::OPENSSL_REQUEST_DER), None);
    }

    #[test]
    fn extracts_authority_key_id_and_selects_matching_issuer_candidate() {
        use crate::test_support::{
            TestRng, ed25519_certificate, ed25519_certificate_with_extensions, ed25519_pkcs8,
            ski_extension,
        };
        use crown::{
            asn1::oid,
            x509::{SignatureAlgorithm, keys::PrivateKeyInfo},
        };

        let crl = ed25519_crl();
        let aki = authority_key_id(&crl).expect("signed CRL carries AKI");

        let ca_right = ed25519_certificate("ca", "ca", 9, 9);
        let ca_wrong = ed25519_certificate("ca", "ca", 10, 10);
        assert_eq!(select_issuer(&crl, &[]), None);
        // Single candidate is returned with its verification result so a bad
        // signature is still reported.
        assert_eq!(
            select_issuer(&crl, &[ca_wrong.as_slice()]),
            Some((
                ca_wrong.as_slice(),
                Signature::Failed("the signature does not match")
            ))
        );

        // Real AKI/SKI selection where the match changes the result compared
        // with signature fallback: first candidate can verify (key 9) but has
        // a different SKI, while second candidate matches AKI/SKI (key 10).
        let ca_verifies_wrong_ski =
            ed25519_certificate_with_extensions("ca", "ca", 9, 9, &[ski_extension(&[0xaa; 20])]);
        let ca_matches_aki_wrong_key =
            ed25519_certificate_with_extensions("ca", "ca", 10, 10, &[ski_extension(&aki)]);
        assert_eq!(
            select_issuer(
                &crl,
                &[
                    ca_verifies_wrong_ski.as_slice(),
                    ca_matches_aki_wrong_key.as_slice(),
                ]
            ),
            Some((
                ca_matches_aki_wrong_key.as_slice(),
                Signature::Failed("the signature does not match")
            ))
        );

        // Neither candidate verifies: AKI/SKI still selects the second
        // candidate instead of falling back to the first.
        let ca_wrong_other_ski =
            ed25519_certificate_with_extensions("ca", "ca", 11, 11, &[ski_extension(&[0xbb; 20])]);
        assert_eq!(
            select_issuer(
                &crl,
                &[
                    ca_wrong_other_ski.as_slice(),
                    ca_matches_aki_wrong_key.as_slice(),
                ]
            ),
            Some((
                ca_matches_aki_wrong_key.as_slice(),
                Signature::Failed("the signature does not match")
            ))
        );

        // Multiple candidates sharing the matching SKI fall back to the
        // verifying key among the AKI/SKI-matched subset.
        let ca_matches_aki_right_key =
            ed25519_certificate_with_extensions("ca", "ca", 9, 9, &[ski_extension(&aki)]);
        assert_eq!(
            select_issuer(
                &crl,
                &[
                    ca_matches_aki_wrong_key.as_slice(),
                    ca_matches_aki_right_key.as_slice(),
                ]
            ),
            Some((ca_matches_aki_right_key.as_slice(), Signature::Verified))
        );

        // v1 CRL without AKI: falls back to verifying key among candidates.
        let ed25519_alg =
            der::algorithm_identifier(&ObjectIdentifier::new(oid::OID_ED25519).unwrap(), None);
        let this_update = Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap();
        let v1_tbs = der::sequence(
            &[
                ed25519_alg.clone(),
                Name::from_common_name("ca").encode(),
                der::time(&this_update),
            ]
            .concat(),
        );
        let key = PrivateKeyInfo::parse(&ed25519_pkcs8(9))
            .unwrap()
            .decode()
            .unwrap();
        let sig = SignatureAlgorithm::Ed25519
            .sign(&key, &v1_tbs, &mut TestRng(2))
            .unwrap();
        let v1_crl = der::sequence(&[v1_tbs, ed25519_alg, der::bit_string(0, &sig)].concat());
        assert_eq!(authority_key_id(&v1_crl), None);
        assert_eq!(
            select_issuer(&v1_crl, &[ca_wrong.as_slice(), ca_right.as_slice()]),
            Some((ca_right.as_slice(), Signature::Verified))
        );
        // When no candidate verifies, falls back to the first candidate.
        let ca_other = ed25519_certificate("ca", "ca", 11, 11);
        assert_eq!(
            select_issuer(&v1_crl, &[ca_wrong.as_slice(), ca_other.as_slice()]),
            Some((
                ca_wrong.as_slice(),
                Signature::Failed("the signature does not match")
            ))
        );
    }

    #[test]
    fn parse_file_accepts_pem_der_and_combined_bundles_and_rejects_invalid_or_multiple() {
        use crown::asn1::pem;

        let crl_der = ed25519_crl();
        let (parsed_der, parsed_list) = parse_file(&crl_der).unwrap();
        assert_eq!(parsed_der, crl_der);
        assert_eq!(parsed_list.issuer.to_string(), "CN=ca");

        let crl_pem = pem::encode(PEM_LABEL, &crl_der);
        let (parsed_der, _) = parse_file(crl_pem.as_bytes()).unwrap();
        assert_eq!(parsed_der, crl_der);

        // PEM file holding both a certificate and one CRL succeeds and extracts the CRL.
        let cert_pem = pem::encode(
            "CERTIFICATE",
            crate::test_support::fixture_certificate_der(),
        );
        let combined = format!("{cert_pem}\n{crl_pem}");
        let (parsed_der, _) = parse_file(combined.as_bytes()).unwrap();
        assert_eq!(parsed_der, crl_der);

        // Multiple CRLs in one PEM file are rejected.
        let double = format!("{crl_pem}\n{crl_pem}");
        assert!(
            parse_file(double.as_bytes())
                .unwrap_err()
                .contains("multiple")
        );

        // PEM without any CRL is rejected.
        assert!(
            parse_file(cert_pem.as_bytes())
                .unwrap_err()
                .contains("does not contain a revocation list")
        );

        // Malformed CRL inside PEM or invalid DER is rejected.
        let bad_pem = pem::encode(PEM_LABEL, b"not-der");
        assert!(parse_file(bad_pem.as_bytes()).is_err());
        assert!(parse_file(b"not-a-crl").is_err());
        assert!(parse_file(crate::test_support::fixture_certificate_der()).is_err());
    }
}
