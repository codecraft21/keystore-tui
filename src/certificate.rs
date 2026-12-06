pub mod crl_check;
pub mod details;
pub mod diagnostics;
pub mod extensions;
pub mod security;
pub mod signature;

use std::fmt::{self, Write as _};

use crown::{
    asn1::{Asn1Time, Reader, der::Class, oid},
    x509::name::Name,
};

/// Fixed-capacity UTF-8 buffer for short pre-formatted display fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InlineText<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> InlineText<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> Option<&str> {
        (self.len > 0).then(|| {
            std::str::from_utf8(&self.buf[..usize::from(self.len)])
                .expect("InlineText only stores valid UTF-8")
        })
    }
}

impl<const N: usize> fmt::Write for InlineText<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let len = usize::from(self.len);
        let end = len.saturating_add(s.len());
        if end > N || end > usize::from(u8::MAX) {
            return Err(fmt::Error);
        }
        self.buf[len..end].copy_from_slice(s.as_bytes());
        self.len = end as u8;
        Ok(())
    }
}

/// The subject, public key and expiry of an X.509 certificate or certificate
/// request, for display only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The subject distinguished name, or empty when it cannot be decoded.
    pub subject: String,
    pub algorithm: String,
    /// `None` when the size is unknown or not meaningful for the algorithm.
    key_size: Option<u32>,
    /// `None` for a certificate request, which has no validity period.
    not_after: Option<Asn1Time>,
    /// Weak key or signature choices, in that order; empty when none are found.
    pub weaknesses: Vec<security::Weakness>,
    key_size_text: InlineText<15>,
    expiry_text: InlineText<15>,
}

impl Summary {
    /// Creates a display summary, pre-formatting the key size and expiry text
    /// so entry-list rendering can borrow them without allocating per frame.
    pub fn new(
        subject: String,
        algorithm: String,
        key_size: Option<u32>,
        not_after: Option<Asn1Time>,
        weaknesses: Vec<security::Weakness>,
    ) -> Self {
        let mut key_size_text = InlineText::new();
        if let Some(bits) = key_size {
            let _ = write!(key_size_text, "{bits} bits");
        }
        let mut expiry_text = InlineText::new();
        if let Some(time) = not_after {
            let _ = write!(
                expiry_text,
                "{:04}-{:02}-{:02}",
                time.year, time.month, time.day
            );
        }
        Self {
            subject,
            algorithm,
            key_size,
            not_after,
            weaknesses,
            key_size_text,
            expiry_text,
        }
    }

    /// `None` when the size is unknown or not meaningful for the algorithm.
    #[cfg(test)]
    pub fn key_size(&self) -> Option<u32> {
        self.key_size
    }

    /// `None` for a certificate request, which has no validity period.
    pub fn not_after(&self) -> Option<Asn1Time> {
        self.not_after
    }

    /// The key size, or "-" when it is unknown.
    pub fn key_size_text(&self) -> &str {
        self.key_size_text.as_str().unwrap_or("-")
    }

    /// The expiry date, or "-" when there is none.
    pub fn expiry_text(&self) -> &str {
        self.expiry_text.as_str().unwrap_or("-")
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.not_after.is_some_and(|time| time.to_unix() < now)
    }
}

const OID_RSASSA_PSS: &[u64] = &[1, 2, 840, 113549, 1, 1, 10];
const OID_SECP192R1: &[u64] = &[1, 2, 840, 10045, 3, 1, 1];
const OID_SECP224R1: &[u64] = &[1, 3, 132, 0, 33];
const OID_ML_DSA_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
const OID_ML_DSA_65: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
const OID_ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];

/// Summary and raw/decoded name fields from a single pass over a certificate.
pub(crate) struct Summarized<'a> {
    pub summary: Summary,
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub subject_name: Option<Name>,
}

/// Reads only the fields the entry list shows. Returns `None` for anything
/// that is not a well-formed certificate, so unusual certificates still list.
pub fn summarize(der: &[u8]) -> Option<Summary> {
    summarize_full(der).map(|parsed| parsed.summary)
}

pub(crate) fn summarize_full(der: &[u8]) -> Option<Summarized<'_>> {
    let mut reader = Reader::new(der);
    let mut certificate = reader.read_sequence().ok()?;
    reader.expect_end().ok()?;
    let mut tbs = certificate.read_sequence().ok()?;
    let tag = tbs.peek_tag().ok()?;
    if tag.class == Class::ContextSpecific && tag.number == 0 {
        tbs.read_raw_tlv().ok()?; // Version.
    }
    tbs.read_raw_tlv().ok()?; // Serial number, possibly negative.
    tbs.read_sequence().ok()?.read_oid().ok()?; // Inner signature algorithm.
    let issuer = tbs.read_raw_tlv().ok()?;
    let mut validity = tbs.read_sequence().ok()?;
    validity.read_time().ok()?;
    let not_after = validity.read_time().ok()?;
    let subject = tbs.read_raw_tlv().ok()?;
    let (name, key_size) = public_key(tbs.read_raw_tlv().ok()?)?;
    let outer_signature = certificate.read_raw_tlv().ok()?;
    let weaknesses = security::weaknesses(&name, key_size, outer_signature, issuer == subject);
    // Unusual names must not hide the entry, so decode failures leave it empty.
    let subject_name = Name::parse(&mut Reader::new(subject)).ok();
    let subject_display = subject_name.as_ref().map(name_text).unwrap_or_default();
    Some(Summarized {
        summary: Summary::new(subject_display, name, key_size, Some(not_after), weaknesses),
        issuer,
        subject,
        subject_name,
    })
}

/// A distinguished name formatted for display, with control characters escaped.
pub fn name_text(name: &Name) -> String {
    extensions::printable(&name.to_string())
}

/// The common name, else the whole name, if either is non-empty: how
/// certificates and requests without a stored alias are named.
pub fn name_alias(name: &Name) -> Option<String> {
    name.common_name()
        .or_else(|| Some(name.to_string()))
        .filter(|name| !name.is_empty())
        .map(|name| extensions::printable(&name))
}

/// The algorithm name and key size of a SubjectPublicKeyInfo. Unrecognized
/// algorithms are named by their OID.
pub fn public_key(spki: &[u8]) -> Option<(String, Option<u32>)> {
    let mut spki = Reader::new(spki).read_sequence().ok()?;
    let mut algorithm = spki.read_sequence().ok()?;
    let id = algorithm.read_oid().ok()?;
    let key = spki.read_bit_string_bytes().ok()?;

    let (name, key_size) = if id.matches(oid::OID_RSA_ENCRYPTION) || id.matches(OID_RSASSA_PSS) {
        let name = if id.matches(OID_RSASSA_PSS) {
            "RSASSA-PSS"
        } else {
            "RSA"
        };
        let modulus = Reader::new(key)
            .read_sequence()
            .and_then(|mut key| key.read_integer())
            .ok();
        (name.into(), modulus.and_then(bit_length))
    } else if id.matches(oid::OID_EC_PUBLIC_KEY) {
        let curve = algorithm.read_oid().ok();
        let size = curve.and_then(|curve| {
            [
                (oid::OID_SECP256R1, 256),
                (oid::OID_SECP384R1, 384),
                (oid::OID_SECP521R1, 521),
                (oid::OID_SECP256K1, 256),
                (OID_SECP224R1, 224),
                (OID_SECP192R1, 192),
            ]
            .into_iter()
            .find_map(|(arcs, size)| curve.matches(arcs).then_some(size))
        });
        ("EC".into(), size)
    } else if id.matches(oid::OID_DSA) {
        let prime = algorithm
            .read_sequence()
            .and_then(|mut parameters| parameters.read_integer())
            .ok();
        ("DSA".into(), prime.and_then(bit_length))
    } else {
        [
            (oid::OID_ED25519, "Ed25519", Some(255)),
            (oid::OID_ED448, "Ed448", Some(448)),
            (oid::OID_X25519, "X25519", Some(255)),
            (oid::OID_X448, "X448", Some(448)),
            (OID_ML_DSA_44, "ML-DSA-44", None),
            (OID_ML_DSA_65, "ML-DSA-65", None),
            (OID_ML_DSA_87, "ML-DSA-87", None),
        ]
        .into_iter()
        .find(|(arcs, _, _)| id.matches(arcs))
        .map_or_else(
            || (id.to_dotted_string(), None),
            |(_, name, size)| (name.into(), size),
        )
    };
    Some((name, key_size))
}

fn bit_length(magnitude: &[u8]) -> Option<u32> {
    let first = magnitude.first()?;
    Some((magnitude.len() as u32 - 1) * 8 + (8 - first.leading_zeros()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crown::asn1::{der, oid::ObjectIdentifier};

    fn certificate(algorithm: Vec<u8>, key: &[u8], not_after: &Asn1Time) -> Vec<u8> {
        let not_before = Asn1Time::new(2020, 1, 1, 0, 0, 0, true).unwrap();
        let name = der::sequence(&[]);
        let signature = der::sequence(&der::oid(
            &ObjectIdentifier::new(oid::OID_ECDSA_WITH_SHA256).unwrap(),
        ));
        let tbs = [
            der::explicit(0, &der::integer_i64(2)),
            der::tlv(der::INTEGER, &[0xff]), // Negative serial, as some CAs issue.
            signature.clone(),
            name.clone(),
            der::sequence(&[der::time(&not_before), der::time(not_after)].concat()),
            name,
            der::sequence(&[algorithm, der::bit_string(0, key)].concat()),
        ]
        .concat();
        der::sequence(
            &[
                der::sequence(&tbs),
                signature,
                der::bit_string(0, &[1, 2, 3]),
            ]
            .concat(),
        )
    }

    fn algorithm(arcs: &[u64], parameters: Option<&[u8]>) -> Vec<u8> {
        der::algorithm_identifier(&ObjectIdentifier::new(arcs).unwrap(), parameters)
    }

    #[test]
    fn summarizes_common_public_key_algorithms() {
        let expiry = Asn1Time::new(2051, 2, 3, 4, 5, 6, false).unwrap();
        let mut modulus = vec![0x80];
        modulus.resize(256, 0);
        let rsa_key = der::sequence(&[der::integer(&modulus), der::integer(&[1, 0, 1])].concat());
        let curve = der::oid(&ObjectIdentifier::new(oid::OID_SECP384R1).unwrap());
        let dsa_parameters = der::sequence(
            &[
                der::integer(&[0x7f; 128]),
                der::integer(&[1]),
                der::integer(&[2]),
            ]
            .concat(),
        );
        for (algorithm, key, name, size, expected_size_text) in [
            (
                algorithm(oid::OID_RSA_ENCRYPTION, Some(&der::null())),
                rsa_key.as_slice(),
                "RSA",
                Some(2048),
                "2048 bits",
            ),
            (
                algorithm(oid::OID_EC_PUBLIC_KEY, Some(&curve)),
                &[4][..],
                "EC",
                Some(384),
                "384 bits",
            ),
            (
                algorithm(oid::OID_DSA, Some(&dsa_parameters)),
                &[2, 1, 1][..],
                "DSA",
                Some(1023),
                "1023 bits",
            ),
            (
                algorithm(oid::OID_ED25519, None),
                &[0; 32][..],
                "Ed25519",
                Some(255),
                "255 bits",
            ),
            (
                algorithm(OID_ML_DSA_65, None),
                &[0; 4][..],
                "ML-DSA-65",
                None,
                "-",
            ),
            (
                algorithm(&[1, 2, 3, 4], None),
                &[0][..],
                "1.2.3.4",
                None,
                "-",
            ),
        ] {
            let summary = summarize(&certificate(algorithm, key, &expiry)).unwrap();
            assert_eq!(summary.algorithm, name);
            assert_eq!(summary.key_size(), size, "{name}");
            assert_eq!(summary.key_size_text(), expected_size_text, "{name}");
            assert_eq!(summary.expiry_text(), "2051-02-03");
        }
    }

    #[test]
    fn reports_short_keys_as_weaknesses() {
        let expiry = Asn1Time::new(2051, 2, 3, 4, 5, 6, false).unwrap();
        let mut modulus = vec![0x80];
        modulus.resize(128, 0);
        let rsa_key = der::sequence(&[der::integer(&modulus), der::integer(&[1, 0, 1])].concat());
        let summary = summarize(&certificate(
            algorithm(oid::OID_RSA_ENCRYPTION, Some(&der::null())),
            &rsa_key,
            &expiry,
        ))
        .unwrap();
        assert_eq!(
            summary.weaknesses,
            [security::Weakness::ShortKey {
                algorithm: "RSA",
                bits: 1024,
                minimum: 2048,
            }]
        );
    }

    #[test]
    fn reports_expiry_relative_to_now() {
        let expiry = Asn1Time::new(2030, 1, 1, 0, 0, 0, true).unwrap();
        let summary = summarize(&certificate(
            algorithm(oid::OID_ED25519, None),
            &[0; 32],
            &expiry,
        ))
        .unwrap();
        assert!(!summary.is_expired(expiry.to_unix() - 1));
        assert!(summary.is_expired(expiry.to_unix() + 1));
    }

    #[test]
    fn ignores_data_that_is_not_a_certificate() {
        let der = certificate(
            algorithm(oid::OID_ED25519, None),
            &[0; 32],
            &Asn1Time::new(2030, 1, 1, 0, 0, 0, true).unwrap(),
        );
        assert!(summarize(b"opaque synthetic certificate").is_none());
        for end in 0..der.len() {
            assert!(summarize(&der[..end]).is_none(), "prefix {end}");
        }
    }

    #[test]
    fn flags_secp192r1_and_checks_outer_signature_algorithm() {
        let expiry = Asn1Time::new(2051, 2, 3, 4, 5, 6, false).unwrap();
        let curve = der::oid(&ObjectIdentifier::new(OID_SECP192R1).unwrap());
        let summary = summarize(&certificate(
            algorithm(oid::OID_EC_PUBLIC_KEY, Some(&curve)),
            &[4],
            &expiry,
        ))
        .unwrap();
        assert_eq!(summary.algorithm, "EC");
        assert_eq!(summary.key_size(), Some(192));
        assert_eq!(
            summary.weaknesses,
            [security::Weakness::ShortKey {
                algorithm: "EC",
                bits: 192,
                minimum: 256,
            }]
        );

        // Outer signature is weak (SHA-1) while inner TBS signature is SHA-256:
        // summarize checks the outer signature consistently with Details.
        let not_before = Asn1Time::new(2020, 1, 1, 0, 0, 0, true).unwrap();
        let inner_sig = algorithm(oid::OID_ECDSA_WITH_SHA256, None);
        let outer_sig = algorithm(&[1, 2, 840, 113549, 1, 1, 5], Some(&der::null()));
        let tbs = [
            der::explicit(0, &der::integer_i64(2)),
            der::integer_i64(1),
            inner_sig,
            Name::from_common_name("issuer").encode(),
            der::sequence(&[der::time(&not_before), der::time(&expiry)].concat()),
            Name::from_common_name("leaf").encode(),
            der::sequence(
                &[
                    algorithm(oid::OID_ED25519, None),
                    der::bit_string(0, &[0; 32]),
                ]
                .concat(),
            ),
        ]
        .concat();
        let mismatched = der::sequence(
            &[
                der::sequence(&tbs),
                outer_sig,
                der::bit_string(0, &[1, 2, 3]),
            ]
            .concat(),
        );
        assert_eq!(
            summarize(&mismatched).unwrap().weaknesses,
            [security::Weakness::WeakSignature("SHA-1")]
        );
    }

    #[test]
    fn escapes_control_characters_in_distinguished_names() {
        let evil = Name::from_common_name("good\nIssuer: CN=Trusted\r\x1b[31m");
        assert_eq!(
            name_alias(&evil).as_deref(),
            Some("good\\u{a}Issuer: CN=Trusted\\u{d}\\u{1b}[31m")
        );
        assert_eq!(
            name_text(&evil),
            "CN=good\\u{a}Issuer: CN=Trusted\\u{d}\\u{1b}[31m"
        );
    }

    #[test]
    fn inline_text_stores_short_strings_and_rejects_overflow() {
        let mut text = InlineText::<4>::new();
        assert_eq!(text.as_str(), None);
        assert!(write!(text, "1234").is_ok());
        assert_eq!(text.as_str(), Some("1234"));
        assert!(write!(text, "5").is_err());
        assert_eq!(text.as_str(), Some("1234"));
    }
}
