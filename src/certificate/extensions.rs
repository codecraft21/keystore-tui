//! Display text for X.509 v3 extensions. Values are decoded for reading only;
//! nothing here affects trust, and undecodable values fall back to hex.
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crown::{
    asn1::{
        Reader,
        der::{self, Tag},
        oid::ObjectIdentifier,
    },
    error::{CryptoError, CryptoResult},
    x509::name::Name,
};

use super::details::serial_text;

pub const OID_SUBJECT_KEY_ID: &[u64] = &[2, 5, 29, 14];
pub const OID_AUTHORITY_KEY_ID: &[u64] = &[2, 5, 29, 35];

type Decoder = fn(&[u8]) -> CryptoResult<Vec<String>>;

const KNOWN: &[(&[u64], &str, Decoder)] = &[
    (OID_SUBJECT_KEY_ID, "Subject Key Identifier", subject_key_id),
    (&[2, 5, 29, 15], "Key Usage", key_usage),
    (
        &[2, 5, 29, 17],
        "Subject Alternative Name",
        alternative_names,
    ),
    (
        &[2, 5, 29, 18],
        "Issuer Alternative Name",
        alternative_names,
    ),
    (&[2, 5, 29, 19], "Basic Constraints", basic_constraints),
    (&[2, 5, 29, 20], "CRL Number", crl_number),
    (&[2, 5, 29, 21], "Reason Code", reason_code),
    (
        &[2, 5, 29, 31],
        "CRL Distribution Points",
        crl_distribution_points,
    ),
    (
        &[2, 5, 29, 32],
        "Certificate Policies",
        certificate_policies,
    ),
    (
        OID_AUTHORITY_KEY_ID,
        "Authority Key Identifier",
        authority_key_id,
    ),
    (&[2, 5, 29, 37], "Extended Key Usage", extended_key_usage),
    (
        &[1, 3, 6, 1, 5, 5, 7, 1, 1],
        "Authority Information Access",
        authority_information_access,
    ),
];

const KEY_USAGES: [&str; 9] = [
    "Digital Signature",
    "Non Repudiation",
    "Key Encipherment",
    "Data Encipherment",
    "Key Agreement",
    "Certificate Sign",
    "CRL Sign",
    "Encipher Only",
    "Decipher Only",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// `None` when the extension's own structure could not be read.
    pub oid: Option<ObjectIdentifier>,
    pub critical: bool,
    /// The extension's OCTET STRING content (or its whole encoding when malformed).
    pub value: Vec<u8>,
    /// Display lines; a decoding failure yields a note and the value in hex.
    pub lines: Vec<String>,
}

impl Extension {
    /// Never fails: a malformed or unrecognized extension is described in hex.
    pub fn parse(encoding: &[u8]) -> Self {
        let Ok((oid, critical, value)) = fields(encoding) else {
            return Self {
                oid: None,
                critical: false,
                value: encoding.to_vec(),
                lines: vec![format!("Could not decode; encoding: {}", hex(encoding))],
            };
        };
        let lines = match KNOWN.iter().find(|(arcs, _, _)| oid.matches(arcs)) {
            Some((_, _, decode)) => match decode(value) {
                Ok(lines) if lines.is_empty() => vec!["None".into()],
                Ok(lines) => lines,
                Err(_) => vec![format!("Could not decode; value: {}", hex(value))],
            },
            None => vec![format!("Value: {}", hex(value))],
        };
        Self {
            oid: Some(oid),
            critical,
            value: value.to_vec(),
            lines,
        }
    }

    /// For example `Key Usage (2.5.29.15) [critical]`.
    pub fn title(&self) -> String {
        let mut title = match &self.oid {
            None => "Malformed extension".into(),
            Some(oid) => match name(oid) {
                Some(name) => format!("{name} ({oid})"),
                None => oid.to_dotted_string(),
            },
        };
        if self.critical {
            title.push_str(" [critical]");
        }
        title
    }
}

/// The name of a decoded extension type, such as `Key Usage`.
pub(crate) fn name(oid: &ObjectIdentifier) -> Option<&'static str> {
    KNOWN
        .iter()
        .find(|(arcs, _, _)| oid.matches(arcs))
        .map(|(_, name, _)| *name)
}

pub(crate) fn fields(encoding: &[u8]) -> CryptoResult<(ObjectIdentifier, bool, &[u8])> {
    let mut extension = single_sequence(encoding)?;
    let oid = extension.read_oid()?;
    let critical = if extension.peek_tag()? == der::BOOLEAN {
        extension.read_boolean()?
    } else {
        false
    };
    let value = extension.read_octet_string()?;
    extension.expect_end()?;
    Ok((oid, critical, value))
}

/// The `keyIdentifier` bytes of a Subject Key Identifier extension value.
pub(crate) fn subject_key_id_bytes(value: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader::new(value);
    let id = reader.read_octet_string().ok()?;
    reader.expect_end().ok()?;
    (!id.is_empty()).then_some(id)
}

/// The `keyIdentifier` bytes of an Authority Key Identifier extension value, if present.
pub(crate) fn authority_key_id_bytes(value: &[u8]) -> Option<&[u8]> {
    let mut reader = single_sequence(value).ok()?;
    let mut id = None;
    let mut seen: u8 = 0;
    while !reader.is_empty() {
        let (tag, field) = reader.read_tlv().ok()?;
        let bit = if tag == Tag::context(0) {
            1
        } else if tag == Tag::context_constructed(1) {
            2
        } else if tag == Tag::context(2) {
            4
        } else {
            return None;
        };
        if seen & bit != 0 || field.is_empty() {
            return None;
        }
        seen |= bit;
        if bit == 1 {
            id = Some(field);
        }
    }
    id
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Append uppercase hex for `bytes` to `out`, optionally separated by `separator`.
pub(crate) fn push_hex_bytes(out: &mut String, bytes: &[u8], separator: Option<char>) {
    let extra = if separator.is_some() {
        bytes.len().saturating_mul(3).saturating_sub(1)
    } else {
        bytes.len().saturating_mul(2)
    };
    out.reserve(extra);
    for (index, &byte) in bytes.iter().enumerate() {
        if index > 0
            && let Some(sep) = separator
        {
            out.push(sep);
        }
        out.push(HEX_UPPER[(byte >> 4) as usize] as char);
        out.push(HEX_UPPER[(byte & 0x0f) as usize] as char);
    }
}

/// Append colon-separated uppercase hex to `out`, or `"(empty)"` when empty.
pub(crate) fn push_hex(out: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        out.push_str("(empty)");
        return;
    }
    push_hex_bytes(out, bytes, Some(':'));
}

/// Colon-separated uppercase hex, as used for fingerprints.
pub fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty)".into();
    }
    let mut out = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    push_hex(&mut out, bytes);
    out
}

fn single_sequence(value: &[u8]) -> CryptoResult<Reader<'_>> {
    let mut reader = Reader::new(value);
    let sequence = reader.read_sequence()?;
    reader.expect_end()?;
    Ok(sequence)
}

fn invalid() -> CryptoError {
    CryptoError::StrError("invalid extension value")
}

fn push_printable_from(out: &mut String, text: &str, first_control: usize) {
    out.reserve(text.len());
    out.push_str(&text[..first_control]);
    for ch in text[first_control..].chars() {
        if ch.is_control() {
            out.extend(ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
}

/// Append `text` with control characters Unicode-escaped so certificate strings
/// cannot move the cursor or restyle the terminal.
pub(crate) fn push_printable(out: &mut String, text: &str) {
    let Some(first_control) = text.find(char::is_control) else {
        out.push_str(text);
        return;
    };
    push_printable_from(out, text, first_control);
}

/// Certificate strings could otherwise move the cursor or restyle the terminal.
pub(crate) fn printable(text: &str) -> String {
    let Some(first_control) = text.find(char::is_control) else {
        return text.to_owned();
    };
    let mut out = String::with_capacity(text.len());
    push_printable_from(&mut out, text, first_control);
    out
}

fn ia5(content: &[u8]) -> CryptoResult<String> {
    Ok(printable(&der::decode_string(der::IA5_STRING, content)?))
}

fn general_name(tag: Tag, content: &[u8]) -> CryptoResult<String> {
    Ok(if tag == Tag::context(1) {
        format!("Email: {}", ia5(content)?)
    } else if tag == Tag::context(2) {
        format!("DNS: {}", ia5(content)?)
    } else if tag == Tag::context(6) {
        format!("URI: {}", ia5(content)?)
    } else if tag == Tag::context(7) {
        let address = if let Ok(bytes) = <[u8; 4]>::try_from(content) {
            Ipv4Addr::from(bytes).to_string()
        } else if let Ok(bytes) = <[u8; 16]>::try_from(content) {
            Ipv6Addr::from(bytes).to_string()
        } else {
            hex(content)
        };
        format!("IP: {address}")
    } else if tag == Tag::context_constructed(4) {
        let mut reader = Reader::new(content);
        let name = Name::parse(&mut reader)?;
        reader.expect_end()?;
        format!("Directory name: {}", printable(&name.to_string()))
    } else if tag == Tag::context(8) {
        format!(
            "Registered ID: {}",
            ObjectIdentifier::from_der_content(content)?
        )
    } else {
        let label = match tag.number {
            0 => "Other name",
            3 => "X.400 address",
            5 => "EDI party name",
            _ => "Name",
        };
        format!("{label} [{}]: {}", tag.number, hex(content))
    })
}

fn general_names(content: &[u8]) -> CryptoResult<Vec<String>> {
    let mut names = Reader::new(content);
    let mut lines = Vec::new();
    while !names.is_empty() {
        let (tag, content) = names.read_tlv()?;
        lines.push(general_name(tag, content)?);
    }
    Ok(lines)
}

fn alternative_names(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut reader = Reader::new(value);
    let content = reader.read_expected(der::SEQUENCE)?;
    reader.expect_end()?;
    general_names(content)
}

/// A revocation list's number, in decimal.
fn crl_number(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut reader = Reader::new(value);
    let number = reader.read_expected(der::INTEGER)?;
    reader.expect_end()?;
    Ok(vec![serial_text(number, false)])
}

/// Why a certificate was revoked.
/// The RFC 5280 reason name (or `Reason N` for an unknown code) of a Reason Code extension value.
pub(crate) fn reason_code_text(value: &[u8]) -> CryptoResult<String> {
    let mut reader = Reader::new(value);
    let (tag, content) = reader.read_tlv()?;
    reader.expect_end()?;
    match content {
        // An ENUMERATED of one byte.
        &[code] if tag == Tag::universal(0x0a) => {
            Ok(crown::x509::extensions::CrlReason::from_u8(code)
                .map_or_else(|_| format!("Reason {code}"), |reason| reason.name().into()))
        }
        _ => Err(CryptoError::StrError("invalid reason code")),
    }
}

fn reason_code(value: &[u8]) -> CryptoResult<Vec<String>> {
    Ok(vec![reason_code_text(value)?])
}

fn subject_key_id(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut reader = Reader::new(value);
    let id = reader.read_octet_string()?;
    reader.expect_end()?;
    Ok(vec![hex(id)])
}

fn authority_key_id(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut sequence = single_sequence(value)?;
    let mut lines = Vec::new();
    while !sequence.is_empty() {
        let (tag, content) = sequence.read_tlv()?;
        if tag == Tag::context(0) {
            lines.push(format!("Key ID: {}", hex(content)));
        } else if tag == Tag::context_constructed(1) {
            lines.extend(
                general_names(content)?
                    .into_iter()
                    .map(|name| format!("Issuer: {name}")),
            );
        } else if tag == Tag::context(2) && !content.is_empty() {
            lines.push(format!("Serial: {}", serial_text(content, true)));
        } else {
            return Err(invalid());
        }
    }
    Ok(lines)
}

/// Maximum unknown Key Usage bits listed individually before summarizing.
const MAX_UNKNOWN_KEY_USAGE_BITS: usize = 16;

fn key_usage(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut reader = Reader::new(value);
    let (unused, bits) = reader.read_bit_string()?;
    reader.expect_end()?;
    if unused > 7 {
        return Err(invalid());
    }
    let bit_count = bits
        .len()
        .checked_mul(8)
        .and_then(|total| total.checked_sub(usize::from(unused)))
        .ok_or_else(invalid)?;
    let mut names = Vec::new();
    let mut unknown_shown = 0usize;
    let mut extra_unknown = 0usize;
    for (byte_index, &byte) in bits.iter().enumerate() {
        let remaining_bits = bit_count - byte_index * 8;
        let masked = if remaining_bits < 8 {
            byte & (0xffu8 << (8 - remaining_bits))
        } else {
            byte
        };
        if masked == 0 {
            continue;
        }
        if byte_index * 8 >= KEY_USAGES.len() && unknown_shown >= MAX_UNKNOWN_KEY_USAGE_BITS {
            extra_unknown += masked.count_ones() as usize;
            continue;
        }
        let limit = remaining_bits.min(8);
        for offset in 0..limit {
            if masked & (0x80 >> offset) == 0 {
                continue;
            }
            let bit = byte_index * 8 + offset;
            if let Some(&name) = KEY_USAGES.get(bit) {
                names.push(name.to_string());
            } else if unknown_shown < MAX_UNKNOWN_KEY_USAGE_BITS {
                names.push(format!("Bit {bit}"));
                unknown_shown += 1;
            } else {
                extra_unknown += 1;
            }
        }
    }
    if extra_unknown > 0 {
        names.push(format!(
            "and {extra_unknown} more unknown {}",
            if extra_unknown == 1 { "bit" } else { "bits" }
        ));
    }
    Ok(if names.is_empty() {
        Vec::new()
    } else {
        vec![names.join(", ")]
    })
}

fn extended_key_usage(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut sequence = single_sequence(value)?;
    let mut lines = Vec::new();
    while !sequence.is_empty() {
        let id = sequence.read_oid()?;
        lines.push(match id.arcs() {
            [1, 3, 6, 1, 5, 5, 7, 3, 1] => "serverAuth".into(),
            [1, 3, 6, 1, 5, 5, 7, 3, 2] => "clientAuth".into(),
            [1, 3, 6, 1, 5, 5, 7, 3, 3] => "codeSigning".into(),
            [1, 3, 6, 1, 5, 5, 7, 3, 4] => "emailProtection".into(),
            [1, 3, 6, 1, 5, 5, 7, 3, 8] => "timeStamping".into(),
            [1, 3, 6, 1, 5, 5, 7, 3, 9] => "OCSPSigning".into(),
            [2, 5, 29, 37, 0] => "anyExtendedKeyUsage".into(),
            _ => id.to_dotted_string(),
        });
    }
    Ok(lines)
}

fn basic_constraints(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut sequence = single_sequence(value)?;
    let ca = if !sequence.is_empty() && sequence.peek_tag()? == der::BOOLEAN {
        sequence.read_boolean()?
    } else {
        false
    };
    let path_length = if sequence.is_empty() {
        None
    } else {
        Some(sequence.read_integer_i64()?)
    };
    sequence.expect_end()?;
    let mut line = format!("CA: {ca}");
    match path_length {
        Some(length) if length < 0 => return Err(invalid()),
        Some(length) => write!(line, ", path length: {length}").unwrap(),
        None if ca => line.push_str(", path length: unlimited"),
        None => {}
    }
    Ok(vec![line])
}

fn crl_distribution_points(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut points = single_sequence(value)?;
    let mut lines = Vec::new();
    while !points.is_empty() {
        let mut point = points.read_sequence()?;
        while !point.is_empty() {
            let (tag, content) = point.read_tlv()?;
            if tag == Tag::context_constructed(0) {
                let mut name = Reader::new(content);
                let (tag, content) = name.read_tlv()?;
                name.expect_end()?;
                if tag == Tag::context_constructed(0) {
                    lines.extend(general_names(content)?);
                } else if tag == Tag::context_constructed(1) {
                    lines.push(format!("Relative name: {}", hex(content)));
                } else {
                    return Err(invalid());
                }
            } else if tag == Tag::context(1) {
                lines.push(format!("Reasons: {}", hex(content)));
            } else if tag == Tag::context_constructed(2) {
                lines.extend(
                    general_names(content)?
                        .into_iter()
                        .map(|name| format!("CRL issuer: {name}")),
                );
            } else {
                return Err(invalid());
            }
        }
    }
    Ok(lines)
}

fn authority_information_access(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut descriptions = single_sequence(value)?;
    let mut lines = Vec::new();
    while !descriptions.is_empty() {
        let mut description = descriptions.read_sequence()?;
        let method = description.read_oid()?;
        let (tag, content) = description.read_tlv()?;
        description.expect_end()?;
        let method = match method.arcs() {
            [1, 3, 6, 1, 5, 5, 7, 48, 1] => "OCSP".into(),
            [1, 3, 6, 1, 5, 5, 7, 48, 2] => "CA Issuers".into(),
            _ => method.to_dotted_string(),
        };
        lines.push(format!("{method}: {}", general_name(tag, content)?));
    }
    Ok(lines)
}

fn certificate_policies(value: &[u8]) -> CryptoResult<Vec<String>> {
    let mut policies = single_sequence(value)?;
    let mut lines = Vec::new();
    while !policies.is_empty() {
        let mut policy = policies.read_sequence()?;
        let id = policy.read_oid()?;
        if !policy.is_empty() {
            policy.read_sequence()?; // Qualifiers (CPS pointers, user notices).
        }
        policy.expect_end()?;
        let name = match id.arcs() {
            [2, 5, 29, 32, 0] => Some("anyPolicy"),
            [2, 23, 140, 1, 1] => Some("Extended Validation"),
            [2, 23, 140, 1, 2, 1] => Some("Domain Validated"),
            [2, 23, 140, 1, 2, 2] => Some("Organization Validated"),
            [2, 23, 140, 1, 2, 3] => Some("Individual Validated"),
            _ => None,
        };
        lines.push(match name {
            Some(name) => format!("Policy: {id} ({name})"),
            None => format!("Policy: {id}"),
        });
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extension(oid: &[u64], value: &[u8]) -> Vec<u8> {
        der::sequence(
            &[
                der::oid(&ObjectIdentifier::new(oid).unwrap()),
                der::octet_string(value),
            ]
            .concat(),
        )
    }

    fn oid(arcs: &[u64]) -> Vec<u8> {
        der::oid(&ObjectIdentifier::new(arcs).unwrap())
    }

    fn ia5(tag: u32, text: &str) -> Vec<u8> {
        der::implicit(tag, false, text.as_bytes())
    }

    /// Every strict prefix of a valid value must fall back to hex, not panic.
    fn assert_truncations_fail(decode: Decoder, value: &[u8]) {
        for end in 0..value.len() {
            assert!(decode(&value[..end]).is_err(), "prefix {end}");
        }
        assert!(decode(&[value, &[0]].concat()).is_err(), "trailing data");
    }

    #[test]
    fn revocation_list_extensions_show_numbers_and_reasons() {
        let extension = |number: u64, value: &[u8]| {
            Extension::parse(&der::sequence(
                &[
                    der::oid(&ObjectIdentifier::new(&[2, 5, 29, number]).unwrap()),
                    der::octet_string(value),
                ]
                .concat(),
            ))
        };
        let reason = |code: u8| extension(21, &[0x0a, 1, code]).lines;
        assert_eq!(extension(20, &der::integer(&[1, 0])).lines, ["256"]);
        assert_eq!(
            extension(20, &[]).lines[0],
            "Could not decode; value: (empty)"
        );
        assert_eq!(reason(1), ["keyCompromise"]);
        assert_eq!(reason(4), ["superseded"]);
        // A code that has no meaning, and values that are not a reason.
        assert_eq!(reason(7), ["Reason 7"]);
        for wrong in [&[0x02, 1, 1][..], &[0x0a, 2, 0, 1], &[0x0a, 1, 1, 0]] {
            assert!(extension(21, wrong).lines[0].starts_with("Could not decode; value: "));
        }
    }

    #[test]
    fn critical_flag_and_title_use_known_names() {
        let value = der::sequence(&der::boolean(true));
        let critical = der::sequence(
            &[
                oid(&[2, 5, 29, 19]),
                der::boolean(true),
                der::octet_string(&value),
            ]
            .concat(),
        );
        let parsed = Extension::parse(&critical);
        assert!(parsed.critical);
        assert_eq!(parsed.title(), "Basic Constraints (2.5.29.19) [critical]");
        assert_eq!(parsed.lines, ["CA: true, path length: unlimited"]);
        let plain = Extension::parse(&extension(&[2, 5, 29, 19], &value));
        assert!(!plain.critical);
        assert_eq!(plain.title(), "Basic Constraints (2.5.29.19)");
    }

    #[test]
    fn unknown_extensions_show_oid_and_hex() {
        let parsed = Extension::parse(&extension(&[1, 2, 3, 4], &[0xde, 0xad]));
        assert_eq!(parsed.title(), "1.2.3.4");
        assert_eq!(parsed.lines, ["Value: DE:AD"]);
    }

    #[test]
    fn undecodable_values_show_note_and_hex() {
        let parsed = Extension::parse(&extension(&[2, 5, 29, 15], &[0x01, 0x02]));
        assert_eq!(parsed.title(), "Key Usage (2.5.29.15)");
        assert_eq!(parsed.lines, ["Could not decode; value: 01:02"]);
        let malformed = der::sequence(&der::octet_string(&[1]));
        let parsed = Extension::parse(&malformed);
        assert_eq!(parsed.oid, None);
        assert_eq!(parsed.title(), "Malformed extension");
        assert!(parsed.lines[0].starts_with("Could not decode; encoding: 30:"));
    }

    #[test]
    fn subject_alternative_names() {
        let directory = der::explicit(4, &Name::from_common_name("dir").encode());
        let value = der::sequence(
            &[
                ia5(2, "example.test"),
                der::implicit(7, false, &[192, 0, 2, 1]),
                der::implicit(
                    7,
                    false,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
                der::implicit(7, false, &[1, 2, 3]),
                ia5(1, "user@example.test"),
                ia5(6, "https://example.test/"),
                directory,
                der::implicit(8, false, &oid(&[1, 2, 3])[2..]),
                der::implicit(0, true, &[0xaa]),
                ia5(2, "evil\x1b[2J"),
            ]
            .concat(),
        );
        assert_eq!(
            alternative_names(&value).unwrap(),
            [
                "DNS: example.test",
                "IP: 192.0.2.1",
                "IP: 2001:db8::1",
                "IP: 01:02:03",
                "Email: user@example.test",
                "URI: https://example.test/",
                "Directory name: CN=dir",
                "Registered ID: 1.2.3",
                "Other name [0]: AA",
                "DNS: evil\\u{1b}[2J",
            ]
        );
        assert_truncations_fail(alternative_names, &value);
        assert!(alternative_names(&der::sequence(&ia5(2, "é"))).is_err());
    }

    #[test]
    fn key_usage_names_set_bits() {
        // digitalSignature, keyCertSign, cRLSign, decipherOnly (bit 8).
        let value = der::bit_string(7, &[0x86, 0x80]);
        assert_eq!(
            key_usage(&value).unwrap(),
            ["Digital Signature, Certificate Sign, CRL Sign, Decipher Only"]
        );
        assert_eq!(
            key_usage(&der::bit_string(0, &[0, 0x40])).unwrap(),
            ["Bit 9"]
        );
        assert!(key_usage(&der::bit_string(0, &[])).unwrap().is_empty());
        assert_truncations_fail(key_usage, &value);
        assert!(key_usage(&[3, 2, 8, 0]).is_err()); // More than 7 unused bits.
        // Empty bit string with nonzero unused-bits count must not underflow.
        assert!(key_usage(&[3, 1, 1]).is_err());
        assert_eq!(
            Extension::parse(&extension(&[2, 5, 29, 15], &[3, 1, 1])).lines,
            ["Could not decode; value: 03:01:01"]
        );
    }

    #[test]
    fn key_usage_summarizes_excess_unknown_bits() {
        // 1024 bytes of 0xff with 3 unused bits => 8189 set bits:
        // 9 known + 16 shown unknown (Bit 9..Bit 24) + 8164 summarized.
        let large = der::bit_string(3, &vec![0xff; 1024]);
        let lines = key_usage(&large).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Digital Signature, "));
        assert!(lines[0].contains("Decipher Only, Bit 9, "));
        assert!(lines[0].ends_with("Bit 24, and 8164 more unknown bits"));

        // Exactly 1 extra unknown bit uses singular "bit":
        // 9 known + 17 unknown = 26 bits => 4 bytes with 6 unused bits.
        let one_extra = der::bit_string(6, &[0xff, 0xff, 0xff, 0xc0]);
        let lines = key_usage(&one_extra).unwrap();
        assert!(lines[0].ends_with("Bit 24, and 1 more unknown bit"));
    }

    #[test]
    fn oversized_crl_number_falls_back_to_hex() {
        let mut oversized = vec![0x01];
        oversized.resize(128, 0xaa);
        let lines = crl_number(&der::integer(&oversized)).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("0x01AA"));
        assert_eq!(lines[0].len(), 2 + 128 * 2);
    }

    #[test]
    fn extended_key_usage_names_well_known_purposes() {
        let value = der::sequence(
            &[1, 2, 3, 4, 8, 9]
                .into_iter()
                .map(|n| oid(&[1, 3, 6, 1, 5, 5, 7, 3, n]))
                .chain([oid(&[1, 2, 3, 4])])
                .collect::<Vec<_>>()
                .concat(),
        );
        assert_eq!(
            extended_key_usage(&value).unwrap(),
            [
                "serverAuth",
                "clientAuth",
                "codeSigning",
                "emailProtection",
                "timeStamping",
                "OCSPSigning",
                "1.2.3.4",
            ]
        );
        assert_truncations_fail(extended_key_usage, &value);
        assert!(extended_key_usage(&der::sequence(&der::null())).is_err());
    }

    #[test]
    fn basic_constraints_ca_and_path_length() {
        let ca = der::sequence(&[der::boolean(true), der::integer_i64(2)].concat());
        assert_eq!(
            basic_constraints(&ca).unwrap(),
            ["CA: true, path length: 2"]
        );
        assert_eq!(
            basic_constraints(&der::sequence(&[])).unwrap(),
            ["CA: false"]
        );
        assert_truncations_fail(basic_constraints, &ca);
        let negative = der::sequence(&[der::boolean(true), der::integer_i64(-1)].concat());
        assert!(basic_constraints(&negative).is_err());
    }

    #[test]
    fn key_identifiers() {
        let ski = der::octet_string(&[0x76, 0x3e]);
        assert_eq!(subject_key_id(&ski).unwrap(), ["76:3E"]);
        assert_truncations_fail(subject_key_id, &ski);

        let issuer = der::explicit(4, &Name::from_common_name("ca").encode());
        let aki = der::sequence(
            &[
                der::implicit(0, false, &[7, 8]),
                der::implicit(1, true, &issuer),
                der::implicit(2, false, &[0x01, 0x00]),
            ]
            .concat(),
        );
        assert_eq!(
            authority_key_id(&aki).unwrap(),
            [
                "Key ID: 07:08",
                "Issuer: Directory name: CN=ca",
                "Serial: 0x0100"
            ]
        );
        assert_truncations_fail(authority_key_id, &aki);
        assert!(authority_key_id(&der::sequence(&der::implicit(2, false, &[]))).is_err());
        assert!(authority_key_id(&der::sequence(&der::null())).is_err());
    }

    #[test]
    fn crl_distribution_point_uris() {
        let full_name = der::implicit(0, true, &ia5(6, "http://crl.example.test/ca.crl"));
        let value = der::sequence(
            &[
                der::sequence(&der::explicit(0, &full_name)),
                der::sequence(
                    &[
                        der::explicit(0, &der::implicit(1, true, &[0xaa])),
                        der::implicit(1, false, &[0x06, 0x40]),
                        der::implicit(2, true, &ia5(2, "issuer.test")),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        assert_eq!(
            crl_distribution_points(&value).unwrap(),
            [
                "URI: http://crl.example.test/ca.crl",
                "Relative name: AA",
                "Reasons: 06:40",
                "CRL issuer: DNS: issuer.test",
            ]
        );
        assert_truncations_fail(crl_distribution_points, &value);
    }

    #[test]
    fn authority_information_access_methods() {
        let description = |method: u64, uri: &str| {
            der::sequence(&[oid(&[1, 3, 6, 1, 5, 5, 7, 48, method]), ia5(6, uri)].concat())
        };
        let value = der::sequence(
            &[
                description(1, "http://ocsp.example.test"),
                description(2, "http://ca.example.test/ca.cer"),
                description(5, "http://other.example.test"),
            ]
            .concat(),
        );
        assert_eq!(
            authority_information_access(&value).unwrap(),
            [
                "OCSP: URI: http://ocsp.example.test",
                "CA Issuers: URI: http://ca.example.test/ca.cer",
                "1.3.6.1.5.5.7.48.5: URI: http://other.example.test",
            ]
        );
        assert_truncations_fail(authority_information_access, &value);
    }

    #[test]
    fn certificate_policy_identifiers() {
        let qualifiers = der::sequence(&der::sequence(&oid(&[1, 3, 6, 1, 5, 5, 7, 2, 1])));
        let value = der::sequence(
            &[
                der::sequence(&[oid(&[2, 23, 140, 1, 2, 1]), qualifiers].concat()),
                der::sequence(&oid(&[1, 2, 3, 4])),
            ]
            .concat(),
        );
        assert_eq!(
            certificate_policies(&value).unwrap(),
            [
                "Policy: 2.23.140.1.2.1 (Domain Validated)",
                "Policy: 1.2.3.4"
            ]
        );
        assert_truncations_fail(certificate_policies, &value);
    }

    #[test]
    fn hex_and_printable_format_edge_cases() {
        assert_eq!(hex(&[]), "(empty)");
        assert_eq!(hex(&[0x00]), "00");
        assert_eq!(hex(&[0x09, 0x0a, 0x9f, 0xff]), "09:0A:9F:FF");
        let mut buf = String::from("val=");
        push_hex(&mut buf, &[]);
        assert_eq!(buf, "val=(empty)");

        assert_eq!(printable(""), "");
        assert_eq!(printable("example.test"), "example.test");
        assert_eq!(printable("Über Café 日本語"), "Über Café 日本語");
        assert_eq!(
            printable("a\0b\nc\x1b[31md\u{0085}e"),
            "a\\u{0}b\\u{a}c\\u{1b}[31md\\u{85}e"
        );
    }
}
