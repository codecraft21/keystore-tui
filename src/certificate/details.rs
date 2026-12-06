//! Display-only certificate metadata. Public keys and signatures are never verified here.
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use crown::{
    asn1::{Asn1Time, Reader, der, oid::ObjectIdentifier},
    error::{CryptoError, CryptoResult},
    x509::{algorithm::AlgorithmIdentifier, name::Name},
};

use super::extensions::{self, Extension, OID_AUTHORITY_KEY_ID, OID_SUBJECT_KEY_ID};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    pub version: i64,
    pub subject: Name,
    pub issuer: Name,
    pub serial_hex: String,
    pub serial_decimal: String,
    pub not_before: Asn1Time,
    pub not_after: Asn1Time,
    pub signature_algorithm: Cow<'static, str>,
    /// In certificate order; empty when the certificate has none.
    pub extensions: Vec<Extension>,
}

struct ParsedCertificate<'a> {
    version: i64,
    serial: &'a [u8],
    issuer: Name,
    not_before: Asn1Time,
    not_after: Asn1Time,
    subject: Name,
    signature_oid: ObjectIdentifier,
    tbs_rest: Reader<'a>,
}

fn parse_certificate_parts(encoding: &[u8]) -> CryptoResult<ParsedCertificate<'_>> {
    let mut reader = Reader::new(encoding);
    let mut certificate = reader.read_sequence()?;
    reader.expect_end()?;
    let mut tbs = certificate.read_sequence()?;
    let version = if tbs.peek_tag()? == der::Tag::context_constructed(0) {
        tbs.read_explicit(0)?
            .read_integer_i64()?
            .checked_add(1)
            .ok_or(CryptoError::StrError("invalid certificate version"))?
    } else {
        1
    };
    let serial = tbs.read_expected(der::INTEGER)?;
    if serial.is_empty() {
        return Err(CryptoError::StrError("empty certificate serial"));
    }
    AlgorithmIdentifier::parse(&mut tbs)?;
    let issuer = Name::parse(&mut tbs)?;
    let mut validity = tbs.read_sequence()?;
    let not_before = validity.read_time()?;
    let not_after = validity.read_time()?;
    validity.expect_end()?;
    let subject = Name::parse(&mut tbs)?;
    tbs.read_sequence()?; // SPKI: summarize() tolerates algorithms crown cannot decode.
    let signature_oid = AlgorithmIdentifier::parse(&mut certificate)?.oid;
    certificate.read_bit_string()?;
    certificate.expect_end()?;
    Ok(ParsedCertificate {
        version,
        serial,
        issuer,
        not_before,
        not_after,
        subject,
        signature_oid,
        tbs_rest: tbs,
    })
}

/// The Subject Key Identifier bytes of a certificate, if present and
/// unambiguously encoded.
pub(crate) fn subject_key_id(encoding: &[u8]) -> Option<Vec<u8>> {
    let mut parsed = parse_certificate_parts(encoding).ok()?;
    let mut found = None;
    while !parsed.tbs_rest.is_empty() {
        if parsed.tbs_rest.peek_tag().ok()? == der::Tag::context_constructed(3) {
            let mut explicit = parsed.tbs_rest.read_explicit(3).ok()?;
            let mut extensions = explicit.read_sequence().ok()?;
            while !extensions.is_empty() {
                let raw = extensions.read_raw_tlv().ok()?;
                let Ok((oid, _, value)) = extensions::fields(raw) else {
                    continue;
                };
                if oid.matches(OID_SUBJECT_KEY_ID) {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(extensions::subject_key_id_bytes(value)?.to_vec());
                }
            }
        } else {
            parsed.tbs_rest.read_raw_tlv().ok()?;
        }
    }
    found
}

impl Details {
    pub fn parse(encoding: &[u8]) -> CryptoResult<Self> {
        let mut parsed = parse_certificate_parts(encoding)?;
        let mut details = Self {
            version: parsed.version,
            subject: parsed.subject,
            issuer: parsed.issuer,
            serial_hex: serial_text(parsed.serial, true),
            serial_decimal: serial_text(parsed.serial, false),
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            signature_algorithm: signature_name(&parsed.signature_oid),
            extensions: Vec::new(),
        };
        while !parsed.tbs_rest.is_empty() {
            if parsed.tbs_rest.peek_tag()? == der::Tag::context_constructed(3) {
                let mut explicit = parsed.tbs_rest.read_explicit(3)?;
                let mut extensions = explicit.read_sequence()?;
                while !extensions.is_empty() {
                    // A malformed extension is described, not fatal to the other details.
                    details
                        .extensions
                        .push(Extension::parse(extensions.read_raw_tlv()?));
                }
            } else {
                parsed.tbs_rest.read_raw_tlv()?; // Optional issuer/subject unique identifiers.
            }
        }
        Ok(details)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NameKey(Name);

impl Hash for NameKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.rdns.len().hash(state);
        for rdn in &self.0.rdns {
            rdn.attributes.len().hash(state);
            for attr in &rdn.attributes {
                attr.oid.arcs().hash(state);
                std::mem::discriminant(&attr.tag.class).hash(state);
                attr.tag.constructed.hash(state);
                attr.tag.number.hash(state);
                attr.value.hash(state);
            }
        }
    }
}

struct ChainInfo {
    subject: NameKey,
    issuer: NameKey,
    serial_hex: String,
    subject_key_id: Option<Vec<u8>>,
    authority_key_id: Option<Vec<u8>>,
    authority_serial_hex: Option<String>,
    authority_issuers: Vec<NameKey>,
}

impl ChainInfo {
    fn parse(encoding: &[u8]) -> CryptoResult<Self> {
        let mut parsed = parse_certificate_parts(encoding)?;
        let mut info = Self {
            subject: NameKey(parsed.subject),
            issuer: NameKey(parsed.issuer),
            serial_hex: serial_text(parsed.serial, true),
            subject_key_id: None,
            authority_key_id: None,
            authority_serial_hex: None,
            authority_issuers: Vec::new(),
        };
        while !parsed.tbs_rest.is_empty() {
            if parsed.tbs_rest.peek_tag()? == der::Tag::context_constructed(3) {
                let mut explicit = parsed.tbs_rest.read_explicit(3)?;
                let mut extensions = explicit.read_sequence()?;
                while !extensions.is_empty() {
                    let raw = extensions.read_raw_tlv()?;
                    // Optional linking hints must not make otherwise readable certificates disappear.
                    let Ok((oid, _, value)) = extensions::fields(raw) else {
                        continue;
                    };
                    if oid.matches(OID_SUBJECT_KEY_ID) {
                        info.subject_key_id =
                            Reader::new(value).read_octet_string().ok().map(Vec::from);
                    } else if oid.matches(OID_AUTHORITY_KEY_ID) {
                        let _ = info.read_authority(value);
                    }
                }
            } else {
                parsed.tbs_rest.read_raw_tlv()?; // Optional issuer/subject unique identifiers.
            }
        }
        Ok(info)
    }

    fn read_authority(&mut self, value: &[u8]) -> CryptoResult<()> {
        let mut reader = Reader::new(value);
        let mut sequence = reader.read_sequence()?;
        reader.expect_end()?;
        let mut key_id = None;
        let mut serial_hex = None;
        let mut issuers = Vec::new();
        while !sequence.is_empty() {
            let (tag, value) = sequence.read_tlv()?;
            if tag == der::Tag::context(0) {
                key_id = Some(value.to_vec());
            } else if tag == der::Tag::context(2) {
                serial_hex = Some(serial_text(value, true));
            } else if tag == der::Tag::context_constructed(1) {
                let mut names = Reader::new(value);
                while !names.is_empty() {
                    if names.peek_tag()? == der::Tag::context_constructed(4) {
                        issuers.push(NameKey(Name::parse(&mut names.read_explicit(4)?)?));
                    } else {
                        names.read_raw_tlv()?;
                    }
                }
            }
        }
        self.authority_key_id = key_id;
        self.authority_serial_hex = serial_hex;
        self.authority_issuers = issuers;
        Ok(())
    }
}

pub fn time_text(time: &Asn1Time) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

pub fn fingerprint(encoding: &[u8], sha1: bool) -> String {
    if sha1 {
        extensions::hex(&crown::hash::sha1::sum(encoding))
    } else {
        extensions::hex(&crown::hash::sha256::sum256(encoding))
    }
}

/// Decimal conversion is O(N^2) in byte length; integers wider than this
/// (well above RFC 5280's 20-byte limit) fall back to hexadecimal.
const MAX_DECIMAL_BYTES: usize = 64;
/// Upper bound on decimal digits for `MAX_DECIMAL_BYTES` unsigned bytes
/// (`ceil(log10(256)) == 3`, actual max is 155 for 64 bytes).
const MAX_DECIMAL_DIGITS: usize = MAX_DECIMAL_BYTES * 3;

/// Maximum certificates followed when assembling a descriptive chain.
pub(crate) const MAX_CHAIN_DEPTH: usize = 32;

/// INTEGER content is signed two's complement and is not limited to machine integers.
/// An empty `bytes` slice produces `"0x"` in hex mode (preserved deliberately for
/// degenerate encodings) and `"0"` in decimal mode.
pub(crate) fn serial_text(bytes: &[u8], hex: bool) -> String {
    let negative = bytes.first().is_some_and(|byte| byte & 0x80 != 0);
    let owned;
    let raw = if negative {
        let mut magnitude = bytes.to_vec();
        let mut carry = 1u16;
        for byte in magnitude.iter_mut().rev() {
            let value = u16::from(!*byte) + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        owned = magnitude;
        owned.as_slice()
    } else {
        bytes
    };
    let first = raw
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(raw.len().saturating_sub(1));
    let magnitude = &raw[first..];
    if hex || magnitude.len() > MAX_DECIMAL_BYTES {
        let mut out =
            String::with_capacity(usize::from(negative) + 2 + magnitude.len().saturating_mul(2));
        if negative {
            out.push('-');
        }
        out.push_str("0x");
        extensions::push_hex_bytes(&mut out, magnitude, None);
        return out;
    }
    let mut digits = [0u16; MAX_DECIMAL_DIGITS]; // Little-endian decimal digits.
    let mut len = 1;
    for &byte in magnitude {
        let mut carry = u16::from(byte);
        for digit in &mut digits[..len] {
            let value = *digit * 256 + carry;
            *digit = value % 10;
            carry = value / 10;
        }
        while carry != 0 {
            digits[len] = carry % 10;
            len += 1;
            carry /= 10;
        }
    }
    let mut out = String::with_capacity(usize::from(negative) + len);
    if negative {
        out.push('-');
    }
    for &digit in digits[..len].iter().rev() {
        out.push(char::from(b'0' + digit as u8));
    }
    out
}

pub(crate) fn known_signature_name(id: &ObjectIdentifier) -> Option<&'static str> {
    const NAMES: &[(&[u64], &str)] = &[
        (&[1, 2, 840, 113549, 1, 1, 2], "MD2 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 3], "MD4 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 4], "MD5 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 5], "SHA-1 with RSA"),
        (&[1, 3, 14, 3, 2, 29], "SHA-1 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 11], "SHA-256 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 12], "SHA-384 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 13], "SHA-512 with RSA"),
        (&[1, 2, 840, 113549, 1, 1, 10], "RSASSA-PSS"),
        (&[1, 2, 840, 10045, 4, 1], "SHA-1 with ECDSA"),
        (&[1, 2, 840, 10045, 4, 3, 2], "SHA-256 with ECDSA"),
        (&[1, 2, 840, 10045, 4, 3, 3], "SHA-384 with ECDSA"),
        (&[1, 2, 840, 10045, 4, 3, 4], "SHA-512 with ECDSA"),
        (&[1, 2, 840, 10040, 4, 3], "SHA-1 with DSA"),
        (&[1, 3, 14, 3, 2, 27], "SHA-1 with DSA"),
        (&[2, 16, 840, 1, 101, 3, 4, 3, 2], "SHA-256 with DSA"),
        (&[1, 3, 101, 112], "Ed25519"),
        (&[1, 3, 101, 113], "Ed448"),
        (&[2, 16, 840, 1, 101, 3, 4, 3, 17], "ML-DSA-44"),
        (&[2, 16, 840, 1, 101, 3, 4, 3, 18], "ML-DSA-65"),
        (&[2, 16, 840, 1, 101, 3, 4, 3, 19], "ML-DSA-87"),
    ];
    NAMES
        .iter()
        .find_map(|(oid, name)| id.matches(oid).then_some(*name))
}

pub(crate) fn signature_name(id: &ObjectIdentifier) -> Cow<'static, str> {
    known_signature_name(id)
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Cow::Owned(id.to_dotted_string()))
}

/// Build a descriptive, leaf-first chain, never guessing between issuer candidates.
pub fn chain(leaf: &[u8], pool: &[&[u8]]) -> (Vec<Vec<u8>>, Option<&'static str>) {
    ParsedPool::new(pool).chain(leaf)
}

/// Certificate metadata shared by all descriptive chains in one listing.
/// Deduplicates identical encodings and indexes candidates by subject name.
pub(crate) struct ParsedPool<'a> {
    by_der: HashMap<&'a [u8], Option<usize>>,
    certificates: Vec<(&'a [u8], ChainInfo)>,
    by_subject: HashMap<NameKey, Vec<usize>>,
}

impl<'a> ParsedPool<'a> {
    pub(crate) fn new(pool: &[&'a [u8]]) -> Self {
        let mut by_der = HashMap::with_capacity(pool.len());
        let mut certificates = Vec::new();
        let mut by_subject: HashMap<NameKey, Vec<usize>> = HashMap::new();
        for &der in pool {
            if by_der.contains_key(der) {
                continue;
            }
            match ChainInfo::parse(der) {
                Ok(info) => {
                    let index = certificates.len();
                    by_subject
                        .entry(info.subject.clone())
                        .or_default()
                        .push(index);
                    certificates.push((der, info));
                    by_der.insert(der, Some(index));
                }
                Err(_) => {
                    by_der.insert(der, None);
                }
            }
        }
        Self {
            by_der,
            certificates,
            by_subject,
        }
    }

    pub(crate) fn chain(&self, leaf: &[u8]) -> (Vec<Vec<u8>>, Option<&'static str>) {
        let mut chain = vec![leaf.to_vec()];
        // Leaves in the pool (including unreadable ones) reuse their cached result.
        // The compatibility wrapper also accepts leaves outside the pool.
        let leaf_metadata;
        let mut current = match self.by_der.get(leaf) {
            Some(Some(index)) => Some(&self.certificates[*index].1),
            Some(None) => None,
            None => {
                leaf_metadata = ChainInfo::parse(leaf).ok();
                leaf_metadata.as_ref()
            }
        };
        loop {
            let Some(info) = current else {
                return (
                    chain,
                    Some("Certificate could not be decoded; issuer is unavailable."),
                );
            };
            if info.subject == info.issuer {
                return (chain, None);
            }
            let mut matched: Option<(&[u8], &ChainInfo)> = None;
            if let Some(indices) = self.by_subject.get(&info.issuer) {
                for &index in indices {
                    let (der, candidate) = &self.certificates[index];
                    if let (Some(authority), Some(subject)) =
                        (&info.authority_key_id, &candidate.subject_key_id)
                        && authority != subject
                    {
                        continue;
                    }
                    if let Some(serial_hex) = &info.authority_serial_hex
                        && *serial_hex != candidate.serial_hex
                    {
                        continue;
                    }
                    if !info.authority_issuers.is_empty()
                        && !info.authority_issuers.contains(&candidate.issuer)
                    {
                        continue;
                    }
                    if matched.is_some() {
                        return (chain, Some("Issuer could not be determined uniquely."));
                    }
                    matched = Some((*der, candidate));
                }
            }
            let Some((issuer, metadata)) = matched else {
                return (
                    chain,
                    Some("Issuer certificate is not stored or could not be decoded."),
                );
            };
            if chain.iter().any(|der| der.as_slice() == issuer) {
                return (chain, Some("Certificate chain contains a cycle."));
            }
            if chain.len() >= MAX_CHAIN_DEPTH {
                return (chain, Some("Certificate chain exceeds the maximum depth."));
            }
            chain.push(issuer.to_vec());
            current = Some(metadata);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fixture_certificate_der, metadata_certificate};

    fn extension(oid: &[u64], value: &[u8]) -> Vec<u8> {
        der::sequence(
            &[
                der::oid(&ObjectIdentifier::new(oid).unwrap()),
                der::octet_string(value),
            ]
            .concat(),
        )
    }

    #[test]
    fn reads_all_metadata_and_utc_dates() {
        let info = Details::parse(fixture_certificate_der()).unwrap();
        assert_eq!(info.version, 3);
        assert!(!info.subject.to_string().is_empty());
        assert_eq!(info.subject, info.issuer);
        assert_eq!(time_text(&info.not_after), "2036-10-09 19:48:29 UTC");
        assert_eq!(info.signature_algorithm, "SHA-384 with ECDSA");
        assert!(info.serial_hex.starts_with("0x"));
        assert!(info.serial_decimal.chars().all(|ch| ch.is_ascii_digit()));
    }

    #[test]
    fn lists_extensions_and_survives_undecodable_ones() {
        let fixture = Details::parse(fixture_certificate_der()).unwrap();
        assert_eq!(fixture.extensions.len(), 1);
        assert_eq!(
            fixture.extensions[0].title(),
            "Subject Key Identifier (2.5.29.14)"
        );
        let none = Details::parse(&metadata_certificate("leaf", "issuer", &[1], &[])).unwrap();
        assert!(none.extensions.is_empty());

        let ski = extension(&[2, 5, 29, 14], &der::octet_string(&[7]));
        let broken_key_usage = extension(&[2, 5, 29, 15], &[0xff]);
        let malformed = der::sequence(&der::null());
        let unknown = extension(&[1, 2, 3], &[0xab]);
        let cert = metadata_certificate(
            "leaf",
            "issuer",
            &[1],
            &[ski, broken_key_usage, malformed, unknown],
        );
        let info = Details::parse(&cert).unwrap();
        let shown: Vec<_> = info
            .extensions
            .iter()
            .map(|extension| (extension.title(), extension.lines.join("|")))
            .collect();
        assert_eq!(
            shown,
            [
                ("Subject Key Identifier (2.5.29.14)".into(), "07".into()),
                (
                    "Key Usage (2.5.29.15)".into(),
                    "Could not decode; value: FF".into()
                ),
                (
                    "Malformed extension".into(),
                    "Could not decode; encoding: 30:02:05:00".into()
                ),
                ("1.2.3".into(), "Value: AB".into()),
            ]
        );
        let chain_info = ChainInfo::parse(&cert).unwrap();
        assert_eq!(chain_info.subject_key_id.as_deref(), Some(&[7][..]));
    }

    #[test]
    fn signed_serials_do_not_overflow_and_ignore_sign_padding() {
        for (serial, hex, decimal) in [
            (vec![0], "0x00", "0"),
            (vec![0, 0x80], "0x80", "128"),
            (vec![0, 0, 1], "0x01", "1"),
            (vec![0xff], "-0x01", "-1"),
            (vec![0x80], "-0x80", "-128"),
            (vec![0xff, 0], "-0x0100", "-256"),
            (
                vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "0x0100000000000000000000000000000000",
                "340282366920938463463374607431768211456",
            ),
        ] {
            let info =
                Details::parse(&metadata_certificate("leaf", "issuer", &serial, &[])).unwrap();
            assert_eq!(info.serial_hex, hex);
            assert_eq!(info.serial_decimal, decimal);
        }
    }

    #[test]
    fn fingerprints_hash_original_bytes() {
        assert_eq!(
            fingerprint(b"abc", false),
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
        assert_eq!(
            fingerprint(b"abc", true),
            "A9:99:3E:36:47:06:81:6A:BA:3E:25:71:78:50:C2:6C:9C:D0:D8:9D"
        );
    }

    #[test]
    fn unknown_signature_and_key_algorithms_still_show_metadata() {
        let unknown =
            der::algorithm_identifier(&ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(), None);
        let original = metadata_certificate("leaf", "issuer", &[0xff], &[]);
        let mut certificate = Reader::new(&original).read_sequence().unwrap();
        let mut tbs = certificate.read_sequence().unwrap();
        let mut fields = Vec::new();
        while !tbs.is_empty() {
            fields.push(tbs.read_raw_tlv().unwrap().to_vec());
        }
        fields[2] = unknown.clone();
        fields[6] = der::sequence(&[unknown.clone(), der::bit_string(0, &[0; 8])].concat());
        let encoding = der::sequence(
            &[
                der::sequence(&fields.concat()),
                unknown,
                der::bit_string(0, &[1]),
            ]
            .concat(),
        );
        let info = Details::parse(&encoding).unwrap();
        assert_eq!(info.signature_algorithm, "1.2.3.4");
        assert!(matches!(info.signature_algorithm, Cow::Owned(_)));
        assert!(matches!(
            signature_name(&ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap()),
            Cow::Borrowed("Ed25519")
        ));
        assert_eq!(info.serial_decimal, "-1");
        assert_eq!(
            crate::certificate::summarize(&encoding).unwrap().algorithm,
            "1.2.3.4"
        );
    }

    #[test]
    fn malformed_and_truncated_certificates_are_recoverable() {
        let encoding = fixture_certificate_der();
        for end in 0..encoding.len() {
            assert!(Details::parse(&encoding[..end]).is_err());
        }
        assert!(Details::parse(b"not a certificate").is_err());
    }

    #[test]
    fn links_available_chain_and_excludes_duplicates_and_unrelated_certificates() {
        let leaf = metadata_certificate("leaf", "intermediate", &[1], &[]);
        let intermediate = metadata_certificate("intermediate", "root", &[2], &[]);
        let root = metadata_certificate("root", "root", &[3], &[]);
        let unrelated = metadata_certificate("other", "other", &[4], &[]);
        let (certificates, warning) =
            chain(&leaf, &[&root, &unrelated, &intermediate, &root, &leaf]);
        assert_eq!(certificates, [leaf, intermediate, root]);
        assert_eq!(warning, None);
    }

    #[test]
    fn shared_pool_builds_independent_chains_and_accepts_leaves_outside_pool() {
        let first = metadata_certificate("first", "intermediate", &[1], &[]);
        let second = metadata_certificate("second", "intermediate", &[2], &[]);
        let intermediate = metadata_certificate("intermediate", "root", &[3], &[]);
        let root = metadata_certificate("root", "root", &[4], &[]);
        let encodings: &[&[u8]] = &[&root, b"unreadable", &first, &intermediate, &root];
        let pool = ParsedPool::new(encodings);
        for leaf in [&first, &second, &first] {
            assert_eq!(
                pool.chain(leaf),
                (vec![leaf.clone(), intermediate.clone(), root.clone()], None)
            );
        }
        assert_eq!(
            pool.chain(b"unreadable"),
            (
                vec![b"unreadable".to_vec()],
                Some("Certificate could not be decoded; issuer is unavailable.")
            )
        );
    }

    #[test]
    fn explains_missing_ambiguous_cyclic_and_unreadable_issuers() {
        let leaf = metadata_certificate("leaf", "issuer", &[1], &[]);
        let issuer = metadata_certificate("issuer", "issuer", &[2], &[]);
        let other_issuer = metadata_certificate("issuer", "issuer", &[3], &[]);
        assert!(chain(&leaf, &[]).1.unwrap().contains("not stored"));
        assert!(
            chain(&leaf, &[b"unreadable"])
                .1
                .unwrap()
                .contains("not stored")
        );
        assert!(
            chain(&leaf, &[&issuer, &other_issuer])
                .1
                .unwrap()
                .contains("uniquely")
        );
        let cyclic_issuer = metadata_certificate("issuer", "leaf", &[2], &[]);
        assert!(
            chain(&leaf, &[&leaf, &cyclic_issuer])
                .1
                .unwrap()
                .contains("cycle")
        );
        assert!(chain(b"unreadable", &[]).1.unwrap().contains("decoded"));
    }

    #[test]
    fn authority_key_and_serial_identifiers_disambiguate_issuers() {
        let ski = |id: u8| extension(&[2, 5, 29, 14], &der::octet_string(&[id]));
        let aki =
            der::sequence(&[der::implicit(0, false, &[7]), der::implicit(2, false, &[2])].concat());
        let leaf =
            metadata_certificate("leaf", "issuer", &[1], &[extension(&[2, 5, 29, 35], &aki)]);
        let issuer = metadata_certificate("issuer", "issuer", &[2], &[ski(7)]);
        let wrong_id = metadata_certificate("issuer", "issuer", &[2], &[ski(8)]);
        let wrong_serial = metadata_certificate("issuer", "issuer", &[3], &[ski(7)]);
        let (certificates, warning) = chain(&leaf, &[&wrong_id, &wrong_serial, &issuer]);
        assert_eq!(certificates, [leaf, issuer]);
        assert_eq!(warning, None);
    }

    #[test]
    fn oversized_serials_fall_back_to_hex_without_quadratic_work() {
        let at_limit = vec![0x01; MAX_DECIMAL_BYTES];
        let info = Details::parse(&metadata_certificate("leaf", "issuer", &at_limit, &[])).unwrap();
        assert!(info.serial_decimal.chars().all(|ch| ch.is_ascii_digit()));

        let mut over_limit = vec![0x01];
        over_limit.resize(MAX_DECIMAL_BYTES + 1, 0xab);
        let info =
            Details::parse(&metadata_certificate("leaf", "issuer", &over_limit, &[])).unwrap();
        assert_eq!(info.serial_decimal, info.serial_hex);
        assert!(info.serial_decimal.starts_with("0x01AB"));

        let mut negative_over = vec![0x80];
        negative_over.resize(MAX_DECIMAL_BYTES + 1, 0x00);
        let info =
            Details::parse(&metadata_certificate("leaf", "issuer", &negative_over, &[])).unwrap();
        assert_eq!(info.serial_decimal, info.serial_hex);
        assert!(info.serial_decimal.starts_with("-0x80"));

        let huge = vec![0x7f; 4096];
        assert_eq!(serial_text(&huge, false), serial_text(&huge, true));

        // Maximum 64-byte unsigned magnitude (2^512 - 1, 155 decimal digits).
        let mut max_decimal = vec![0x00];
        max_decimal.resize(MAX_DECIMAL_BYTES + 1, 0xff);
        assert_eq!(
            serial_text(&max_decimal, false),
            "13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095"
        );
        assert_eq!(serial_text(&[], true), "0x");
        assert_eq!(serial_text(&[], false), "0");
    }

    #[test]
    fn caps_deep_chains_at_max_depth() {
        let total = MAX_CHAIN_DEPTH + 4;
        let certs: Vec<Vec<u8>> = (0..total)
            .map(|i| {
                let subject = format!("c{i}");
                let issuer = if i + 1 == total {
                    subject.clone()
                } else {
                    format!("c{}", i + 1)
                };
                metadata_certificate(&subject, &issuer, &[(i + 1) as u8], &[])
            })
            .collect();
        let pool_slices: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        let pool = ParsedPool::new(&pool_slices);

        let (capped, warning) = pool.chain(&certs[0]);
        assert_eq!(capped.len(), MAX_CHAIN_DEPTH);
        assert_eq!(capped, certs[..MAX_CHAIN_DEPTH]);
        assert_eq!(
            warning,
            Some("Certificate chain exceeds the maximum depth.")
        );

        let (exact, warning) = pool.chain(&certs[total - MAX_CHAIN_DEPTH]);
        assert_eq!(exact.len(), MAX_CHAIN_DEPTH);
        assert_eq!(warning, None);
    }

    #[test]
    fn malformed_authority_key_identifier_leaves_no_partial_state() {
        // Valid [0] keyIdentifier followed by a malformed [1] authorityCertIssuer.
        let bad_aki = der::sequence(
            &[
                der::implicit(0, false, &[7, 8, 9]),
                der::implicit(1, true, &[0xa4, 0x05, 0x30]),
            ]
            .concat(),
        );
        let cert = metadata_certificate(
            "leaf",
            "issuer",
            &[1],
            &[extension(&[2, 5, 29, 35], &bad_aki)],
        );
        let info = ChainInfo::parse(&cert).unwrap();
        assert_eq!(info.authority_key_id, None);
        assert_eq!(info.authority_serial_hex, None);
        assert!(info.authority_issuers.is_empty());

        // Trailing bytes after the SEQUENCE also fail cleanly without leaking state.
        let mut trailing_aki = der::sequence(&der::implicit(0, false, &[7, 8, 9]));
        trailing_aki.push(0x00);
        let cert = metadata_certificate(
            "leaf",
            "issuer",
            &[1],
            &[extension(&[2, 5, 29, 35], &trailing_aki)],
        );
        let info = ChainInfo::parse(&cert).unwrap();
        assert_eq!(info.authority_key_id, None);
    }

    #[test]
    fn extracts_subject_key_id_and_rejects_duplicate_malformed_or_empty() {
        let valid_ski = extension(&[2, 5, 29, 14], &der::octet_string(&[1, 2, 3, 4]));
        let cert = metadata_certificate("ca", "ca", &[1], std::slice::from_ref(&valid_ski));
        assert_eq!(subject_key_id(&cert), Some(vec![1, 2, 3, 4]));

        // Missing SKI extension.
        let no_ski = metadata_certificate("ca", "ca", &[1], &[]);
        assert_eq!(subject_key_id(&no_ski), None);

        // Duplicate SKI extension.
        let second_ski = extension(&[2, 5, 29, 14], &der::octet_string(&[5, 6, 7, 8]));
        let dup_ski = metadata_certificate("ca", "ca", &[1], &[valid_ski, second_ski]);
        assert_eq!(subject_key_id(&dup_ski), None);

        // Malformed SKI extension (wrong inner tag and trailing bytes).
        let wrong_tag = extension(&[2, 5, 29, 14], &der::integer_i64(42));
        let cert_wrong_tag = metadata_certificate("ca", "ca", &[1], &[wrong_tag]);
        assert_eq!(subject_key_id(&cert_wrong_tag), None);

        let mut trailing_ski = der::octet_string(&[1, 2, 3]);
        trailing_ski.push(0x00);
        let cert_trailing = metadata_certificate(
            "ca",
            "ca",
            &[1],
            &[extension(&[2, 5, 29, 14], &trailing_ski)],
        );
        assert_eq!(subject_key_id(&cert_trailing), None);

        // Empty SKI octet string.
        let empty_ski = extension(&[2, 5, 29, 14], &der::octet_string(&[]));
        let cert_empty = metadata_certificate("ca", "ca", &[1], &[empty_ski]);
        assert_eq!(subject_key_id(&cert_empty), None);

        // Undecodable certificate bytes.
        assert_eq!(subject_key_id(b"not a certificate"), None);
    }
}
