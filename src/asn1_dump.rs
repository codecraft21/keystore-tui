//! A read-only dump of a certificate's or request's DER structure for the
//! detail view, one line per element with its byte offset, much like
//! `openssl asn1parse`. Wrapped DER inside OCTET and BIT STRINGs, such as
//! extension values and public keys, is shown as nested elements.
//!
//! A request's challenge password is a secret shared with the CA, so its value
//! is never shown; neither are a request's undecodable bytes, which could hold
//! it.
use std::fmt::{self, Write as _};

use crown::asn1::{
    Reader,
    der::{self, Class, Tag},
    oid::ObjectIdentifier,
};

use crate::certificate::{
    details::{known_signature_name, time_text},
    extensions::{self, push_hex, push_printable},
};

const OID_CHALLENGE_PASSWORD: &[u64] = &[1, 2, 840, 113549, 1, 9, 7];
/// Deeper elements are summarized; real certificates nest about ten levels.
const MAX_DEPTH: usize = 48;
/// Pre-built two-spaces-per-depth indentation buffer up to `MAX_DEPTH`.
const INDENT: &str = "                                                                                                ";
const _: () = assert!(INDENT.len() == MAX_DEPTH * 2);
/// Keeps an oversized encoding from making every frame slow.
const MAX_LINES: usize = 20_000;
/// Values up to this many bytes are shown inline, longer ones in rows of it.
const HEX_ROW: usize = 16;

/// Names for common OIDs beyond the signature algorithms and decoded extensions.
const NAMES: &[(&[u64], &str)] = &[
    (&[2, 5, 4, 3], "commonName"),
    (&[2, 5, 4, 4], "surname"),
    (&[2, 5, 4, 5], "serialNumber"),
    (&[2, 5, 4, 6], "countryName"),
    (&[2, 5, 4, 7], "localityName"),
    (&[2, 5, 4, 8], "stateOrProvinceName"),
    (&[2, 5, 4, 9], "streetAddress"),
    (&[2, 5, 4, 10], "organizationName"),
    (&[2, 5, 4, 11], "organizationalUnitName"),
    (&[2, 5, 4, 12], "title"),
    (&[2, 5, 4, 42], "givenName"),
    (&[0, 9, 2342, 19200300, 100, 1, 1], "userId"),
    (&[0, 9, 2342, 19200300, 100, 1, 25], "domainComponent"),
    (&[1, 2, 840, 113549, 1, 1, 1], "RSA"),
    (&[1, 2, 840, 10045, 2, 1], "EC public key"),
    (&[1, 2, 840, 10040, 4, 1], "DSA"),
    (&[1, 3, 101, 110], "X25519"),
    (&[1, 3, 101, 111], "X448"),
    (&[1, 2, 840, 10045, 3, 1, 7], "P-256 (secp256r1)"),
    (&[1, 3, 132, 0, 34], "P-384 (secp384r1)"),
    (&[1, 3, 132, 0, 35], "P-521 (secp521r1)"),
    (&[1, 3, 132, 0, 33], "P-224 (secp224r1)"),
    (&[1, 3, 132, 0, 10], "secp256k1"),
    (&[1, 2, 840, 113549, 1, 1, 8], "MGF1"),
    (&[2, 16, 840, 1, 101, 3, 4, 2, 1], "SHA-256"),
    (&[2, 16, 840, 1, 101, 3, 4, 2, 2], "SHA-384"),
    (&[2, 16, 840, 1, 101, 3, 4, 2, 3], "SHA-512"),
    (&[1, 3, 14, 3, 2, 26], "SHA-1"),
    (&[1, 2, 840, 113549, 1, 9, 1], "emailAddress"),
    (&[1, 2, 840, 113549, 1, 9, 2], "unstructuredName"),
    (OID_CHALLENGE_PASSWORD, "challengePassword"),
    (&[1, 2, 840, 113549, 1, 9, 14], "extensionRequest"),
    (
        &[1, 3, 6, 1, 4, 1, 311, 2, 1, 14],
        "Microsoft extension request",
    ),
    (&[2, 5, 29, 20], "CRL Number"),
    (&[2, 5, 29, 30], "Name Constraints"),
    (&[2, 5, 29, 36], "Policy Constraints"),
    (&[2, 5, 29, 54], "Inhibit Any Policy"),
    (&[2, 5, 29, 32, 0], "anyPolicy"),
    (&[2, 5, 29, 37, 0], "anyExtendedKeyUsage"),
    (&[1, 3, 6, 1, 5, 5, 7, 1, 11], "Subject Information Access"),
    (&[1, 3, 6, 1, 5, 5, 7, 1, 24], "TLS Feature"),
    (&[1, 3, 6, 1, 5, 5, 7, 2, 1], "CPS"),
    (&[1, 3, 6, 1, 5, 5, 7, 2, 2], "User Notice"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 1], "serverAuth"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 2], "clientAuth"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 3], "codeSigning"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 4], "emailProtection"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 8], "timeStamping"),
    (&[1, 3, 6, 1, 5, 5, 7, 3, 9], "OCSPSigning"),
    (&[1, 3, 6, 1, 5, 5, 7, 48, 1], "OCSP"),
    (&[1, 3, 6, 1, 5, 5, 7, 48, 2], "CA Issuers"),
    (
        &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
        "Signed Certificate Timestamps",
    ),
    (
        &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 3],
        "Certificate Transparency poison",
    ),
];

/// The dump's display lines, and whether anything was left out to protect a
/// request's challenge password.
pub struct Dump {
    pub lines: Vec<String>,
    pub withheld: bool,
}

/// Dumps every element in `encoding`. With `request`, challenge password
/// values and undecodable bytes are not shown.
pub fn dump(encoding: &[u8], request: bool) -> Dump {
    let mut dumper = Dumper {
        base: encoding,
        width: encoding.len().max(1).ilog10() as usize + 1,
        request,
        lines: Vec::new(),
        truncated: false,
        withheld: false,
    };
    if encoding.is_empty() {
        dumper.lines.push("(empty)".into());
    }
    dumper.elements(encoding, 0);
    if dumper.truncated {
        if dumper.request {
            dumper.withheld = true;
        }
        dumper
            .lines
            .push(format!("Output stopped after {MAX_LINES} lines."));
    }
    Dump {
        lines: dumper.lines,
        withheld: dumper.withheld,
    }
}

/// The name of an OID, when known.
fn oid_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    if let Some((_, name)) = NAMES.iter().find(|(arcs, _)| oid.matches(arcs)) {
        return Some(*name);
    }
    if let Some(name) = extensions::name(oid) {
        return Some(name);
    }
    known_signature_name(oid)
}

struct TagName(Tag);

impl fmt::Display for TagName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.class {
            Class::Universal => match self.0.number {
                1 => f.write_str("BOOLEAN"),
                2 => f.write_str("INTEGER"),
                3 => f.write_str("BIT STRING"),
                4 => f.write_str("OCTET STRING"),
                5 => f.write_str("NULL"),
                6 => f.write_str("OBJECT IDENTIFIER"),
                10 => f.write_str("ENUMERATED"),
                12 => f.write_str("UTF8String"),
                16 => f.write_str("SEQUENCE"),
                17 => f.write_str("SET"),
                18 => f.write_str("NumericString"),
                19 => f.write_str("PrintableString"),
                20 => f.write_str("TeletexString"),
                22 => f.write_str("IA5String"),
                23 => f.write_str("UTCTime"),
                24 => f.write_str("GeneralizedTime"),
                26 => f.write_str("VisibleString"),
                28 => f.write_str("UniversalString"),
                30 => f.write_str("BMPString"),
                number => write!(f, "[UNIVERSAL {number}]"),
            },
            Class::ContextSpecific => write!(f, "[{}]", self.0.number),
            Class::Application => write!(f, "[APPLICATION {}]", self.0.number),
            Class::Private => write!(f, "[PRIVATE {}]", self.0.number),
        }
    }
}

fn tag_name(tag: Tag) -> TagName {
    TagName(tag)
}

/// Whether `content` is exactly one well-formed element of a type that wraps
/// DER, rather than raw bytes that happen to parse. Random key and signature
/// bytes rarely pass this.
fn encapsulates(content: &[u8]) -> bool {
    let mut reader = Reader::new(content);
    let Ok(raw) = reader.read_raw_tlv() else {
        return false;
    };
    if !reader.is_empty() {
        return false;
    }
    let Ok((tag, inner)) = Reader::new(raw).read_tlv() else {
        return false;
    };
    if tag.constructed {
        well_formed(inner, 0)
    } else {
        tag.class == Class::Universal
            && matches!(tag.number, 1..=6 | 12 | 19 | 22 | 23 | 24 | 26 | 30)
    }
}

/// Whether `content` is a complete list of elements, recursively.
fn well_formed(content: &[u8], depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let mut reader = Reader::new(content);
    while !reader.is_empty() {
        match reader.read_tlv() {
            Ok((tag, inner)) if !tag.constructed || well_formed(inner, depth + 1) => {}
            _ => return false,
        }
    }
    true
}

/// The number of elements in a constructed value's content, or `None` when
/// some cannot be read.
fn count(content: &[u8]) -> Option<usize> {
    let mut reader = Reader::new(content);
    let mut count = 0;
    while !reader.is_empty() {
        reader.read_raw_tlv().ok()?;
        count += 1;
    }
    Some(count)
}

struct Plural(usize, &'static str);

impl fmt::Display for Plural {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}{}",
            self.0,
            self.1,
            if self.0 == 1 { "" } else { "s" }
        )
    }
}

fn plural(count: usize, noun: &'static str) -> Plural {
    Plural(count, noun)
}

fn integer_value(content: &[u8]) -> Option<i64> {
    if content.is_empty() || content.len() > 8 {
        return None;
    }
    let fill = if content[0] & 0x80 != 0 { 0xff } else { 0 };
    let mut bytes = [fill; 8];
    bytes[8 - content.len()..].copy_from_slice(content);
    Some(i64::from_be_bytes(bytes))
}

/// Visible ASCII, for implicitly tagged names and URIs.
fn ascii_str(content: &[u8]) -> Option<&str> {
    (!content.is_empty() && content.iter().all(|&b| (b' '..=b'~').contains(&b)))
        .then(|| std::str::from_utf8(content).expect("visible ASCII is valid UTF-8"))
}

struct Dumper<'a> {
    /// The whole encoding, for offsets.
    base: &'a [u8],
    /// Digits in the largest offset.
    width: usize,
    request: bool,
    lines: Vec<String>,
    truncated: bool,
    withheld: bool,
}

impl<'a> Dumper<'a> {
    fn full(&mut self) -> bool {
        if self.lines.len() >= MAX_LINES {
            self.truncated = true;
        }
        self.truncated
    }

    fn offset(&self, slice: &[u8]) -> usize {
        slice.as_ptr() as usize - self.base.as_ptr() as usize
    }

    fn write_line(
        &mut self,
        offset: Option<usize>,
        depth: usize,
        extra_cap: usize,
        write_body: impl FnOnce(&mut String),
    ) {
        if self.full() {
            return;
        }
        let indent = &INDENT[..depth.min(MAX_DEPTH) * 2];
        let mut line = String::with_capacity(self.width + 1 + indent.len() + extra_cap);
        match offset {
            Some(offset) => {
                let _ = write!(line, "{offset:>width$} {indent}", width = self.width);
            }
            None => {
                let _ = write!(line, "{:>width$} {indent}", "", width = self.width);
            }
        }
        write_body(&mut line);
        self.lines.push(line);
    }

    fn line(&mut self, offset: Option<usize>, depth: usize, args: fmt::Arguments<'_>) {
        self.write_line(offset, depth, 64, |line| {
            let _ = line.write_fmt(args);
        });
    }

    /// A value's hex, after `label` when short, or below it in rows when long.
    fn bytes(&mut self, offset: usize, depth: usize, label: fmt::Arguments<'_>, value: &[u8]) {
        if value.len() <= HEX_ROW {
            let hex_len = if value.is_empty() {
                "(empty)".len()
            } else {
                value.len() * 3 - 1
            };
            self.write_line(Some(offset), depth, 24 + hex_len, |line| {
                let _ = line.write_fmt(label);
                line.push(' ');
                push_hex(line, value);
            });
            return;
        }
        self.line(
            Some(offset),
            depth,
            format_args!("{label} ({})", plural(value.len(), "byte")),
        );
        for row in value.chunks(HEX_ROW) {
            if self.full() {
                return;
            }
            let hex_len = row.len() * 3 - 1;
            self.write_line(None, depth + 1, hex_len, |line| push_hex(line, row));
        }
    }

    /// Each element of `content` in turn, then any bytes that cannot be read.
    fn elements(&mut self, content: &'a [u8], depth: usize) {
        let mut reader = Reader::new(content);
        // An attribute's values follow its type; a challenge password's are hidden.
        let mut hide_values = false;
        while !reader.is_empty() {
            if self.full() {
                return;
            }
            let rest = &content[content.len() - reader.remaining()..];
            let element = reader.read_raw_tlv().and_then(|raw| {
                Reader::new(raw)
                    .read_tlv()
                    .map(|(tag, inner)| (raw, tag, inner))
            });
            let (raw, tag, inner) = match element {
                Ok(element) => element,
                Err(error) => {
                    self.undecodable(rest, &error.to_string(), depth);
                    return;
                }
            };
            if hide_values {
                self.withheld = true;
                let name = tag_name(tag);
                self.line(
                    Some(self.offset(raw)),
                    depth,
                    format_args!("{name} (challenge password; not shown)"),
                );
                continue;
            }
            if self.request && tag == der::OBJECT_IDENTIFIER {
                hide_values = ObjectIdentifier::from_der_content(inner)
                    .is_ok_and(|oid| oid.matches(OID_CHALLENGE_PASSWORD));
            }
            self.element(raw, tag, inner, depth);
        }
    }

    fn undecodable(&mut self, rest: &[u8], error: &str, depth: usize) {
        let error = error.strip_prefix("asn1: ").unwrap_or(error);
        let offset = self.offset(rest);
        if self.request {
            self.withheld = true;
            self.line(
                Some(offset),
                depth,
                format_args!(
                    "Could not decode {}: {error}; not shown",
                    plural(rest.len(), "byte")
                ),
            );
        } else {
            self.bytes(
                offset,
                depth,
                format_args!("Could not decode {}: {error}", plural(rest.len(), "byte")),
                rest,
            );
        }
    }

    fn element(&mut self, raw: &'a [u8], tag: Tag, content: &'a [u8], depth: usize) {
        let offset = self.offset(raw);
        let name = tag_name(tag);
        if depth >= MAX_DEPTH {
            if self.request {
                self.withheld = true;
            }
            self.line(
                Some(offset),
                depth,
                format_args!("{name} (nested too deeply; not shown)"),
            );
            return;
        }
        if tag.constructed {
            match count(content) {
                Some(0) => self.line(Some(offset), depth, format_args!("{name} (empty)")),
                Some(count) => self.line(
                    Some(offset),
                    depth,
                    format_args!("{name} ({})", plural(count, "element")),
                ),
                None => self.line(Some(offset), depth, format_args!("{name} (malformed)")),
            }
            self.elements(content, depth + 1);
            return;
        }
        if tag.class != Class::Universal {
            match ascii_str(content) {
                Some(text) => self.line(Some(offset), depth, format_args!("{name} \"{text}\"")),
                None => self.bytes(offset, depth, format_args!("{name}"), content),
            }
            return;
        }
        match tag.number {
            1 => match content {
                [0] => self.line(Some(offset), depth, format_args!("{name} false")),
                [0xff] => self.line(Some(offset), depth, format_args!("{name} true")),
                _ => self.bytes(offset, depth, format_args!("{name} (invalid)"), content),
            },
            2 | 10 => match integer_value(content) {
                Some(value) => self.line(Some(offset), depth, format_args!("{name} {value}")),
                None => self.bytes(offset, depth, format_args!("{name}"), content),
            },
            3 => match content.split_first() {
                Some((0, value)) if encapsulates(value) => {
                    self.line(Some(offset), depth, format_args!("{name} (encapsulates)"));
                    self.elements(value, depth + 1);
                }
                Some((&unused, value)) if unused > 0 => self.bytes(
                    offset,
                    depth,
                    format_args!("{name} ({} unused)", plural(unused.into(), "bit")),
                    value,
                ),
                Some((_, value)) => self.bytes(offset, depth, format_args!("{name}"), value),
                None => self.line(Some(offset), depth, format_args!("{name} (invalid, empty)")),
            },
            4 if encapsulates(content) => {
                self.line(Some(offset), depth, format_args!("{name} (encapsulates)"));
                self.elements(content, depth + 1);
            }
            5 if content.is_empty() => self.line(Some(offset), depth, format_args!("{name}")),
            6 => match ObjectIdentifier::from_der_content(content) {
                Ok(oid) => match oid_name(&oid) {
                    Some(known) => {
                        self.line(Some(offset), depth, format_args!("{name} {oid} ({known})"))
                    }
                    None => self.line(Some(offset), depth, format_args!("{name} {oid}")),
                },
                Err(_) => self.bytes(offset, depth, format_args!("{name} (invalid)"), content),
            },
            12 | 19 | 20 | 22 | 26 | 30 => match der::decode_string(tag, content) {
                Ok(text) => {
                    self.write_line(Some(offset), depth, 16 + 3 + text.len(), |line| {
                        let _ = write!(line, "{name} \"");
                        push_printable(line, &text);
                        line.push('"');
                    });
                }
                Err(_) => self.bytes(offset, depth, format_args!("{name} (invalid)"), content),
            },
            18 => match ascii_str(content) {
                Some(text) => self.line(Some(offset), depth, format_args!("{name} \"{text}\"")),
                None => self.bytes(offset, depth, format_args!("{name}"), content),
            },
            23 | 24 => {
                let parsed = Reader::new(raw).read_time().ok();
                match (ascii_str(content), parsed) {
                    (Some(text), Some(time)) => self.line(
                        Some(offset),
                        depth,
                        format_args!("{name} {} (\"{text}\")", time_text(&time)),
                    ),
                    _ => self.bytes(offset, depth, format_args!("{name} (invalid)"), content),
                }
            }
            _ => self.bytes(offset, depth, format_args!("{name}"), content),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::extensions::hex;
    use crate::test_support::{ed25519_certificate, ed25519_request};

    fn oid(arcs: &[u64]) -> Vec<u8> {
        der::oid(&ObjectIdentifier::new(arcs).unwrap())
    }

    fn joined(dump: &Dump) -> String {
        dump.lines.join("\n")
    }

    #[test]
    fn dumps_certificate_structure_with_offsets_and_names() {
        let certificate = ed25519_certificate("leaf", "root", 3, 2);
        let dump = dump(&certificate, false);
        assert!(!dump.withheld);
        let width = certificate.len().to_string().len();
        assert_eq!(
            dump.lines[0],
            format!("{:>width$} SEQUENCE (3 elements)", 0)
        );
        let text = joined(&dump);
        for expected in [
            "  SEQUENCE (",
            "OBJECT IDENTIFIER 1.3.101.112 (Ed25519)",
            "OBJECT IDENTIFIER 2.5.4.3 (commonName)",
            "UTF8String \"leaf\"",
            " UTC (",
            "BIT STRING (32 bytes)",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        // Nested elements are indented under their parent.
        let subject = dump
            .lines
            .iter()
            .find(|line| line.contains("\"leaf\""))
            .unwrap();
        let indent = subject[width + 1..].len() - subject[width + 1..].trim_start().len();
        assert!(indent >= 8, "{subject}");
    }

    #[test]
    fn values_are_decoded_and_wrapped_der_is_nested() {
        let extension = der::sequence(
            &[
                oid(&[2, 5, 29, 19]),
                der::boolean(true),
                der::octet_string(&der::sequence(
                    &[der::boolean(true), der::integer(&[1])].concat(),
                )),
            ]
            .concat(),
        );
        let text = joined(&dump(&extension, false));
        for expected in [
            "OBJECT IDENTIFIER 2.5.29.19 (Basic Constraints)",
            "BOOLEAN true",
            "OCTET STRING (encapsulates)",
            "INTEGER 1",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }

        let values = der::sequence(
            &[
                der::tlv(der::INTEGER, &[0xff, 0x00]),
                der::integer(&[0x7f; 20]),
                der::octet_string(&[0x02, 0x01, 0x05, 0xaa]),
                der::bit_string(5, &[0xa0]),
                der::implicit(2, false, b"example.test"),
                der::implicit(7, false, &[127, 0, 0, 1]),
                der::null(),
                der::printable_string("A\u{1b}"),
            ]
            .concat(),
        );
        let dump = dump(&values, false);
        let text = joined(&dump);
        for expected in [
            "INTEGER -256",
            "INTEGER (20 bytes)",
            "7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F:7F",
            "OCTET STRING 02:01:05:AA",
            "BIT STRING (5 bits unused) A0",
            "[2] \"example.test\"",
            "[7] 7F:00:00:01",
            "NULL",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        // Control characters cannot restyle the terminal.
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn undecodable_bytes_are_reported_and_hidden_in_requests() {
        let certificate = ed25519_certificate("leaf", "root", 3, 2);
        let truncated = &certificate[..certificate.len() - 1];
        let dump = dump(truncated, false);
        assert!(joined(&dump).contains(&format!(
            "Could not decode {} bytes: truncated",
            truncated.len()
        )));
        assert!(joined(&dump).contains(&hex(&truncated[..4])));
        assert!(!dump.withheld);

        let trailing = [&certificate[..], &[0x05, 0x05]].concat();
        let text = joined(&self::dump(&trailing, false));
        assert!(text.contains("SEQUENCE (3 elements)"));
        assert!(
            text.contains("Could not decode 2 bytes: truncated 05:05"),
            "{text}"
        );

        let request = ed25519_request("device", &[]);
        let truncated = self::dump(&request[..40], true);
        assert!(truncated.withheld);
        assert_eq!(truncated.lines.len(), 1);
        assert!(truncated.lines[0].ends_with("Could not decode 40 bytes: truncated; not shown"));
        assert!(!self::dump(&request, true).withheld);
        assert_eq!(self::dump(b"", false).lines, ["(empty)"]);
    }

    #[test]
    fn challenge_passwords_are_never_shown() {
        let attribute = der::sequence(
            &[
                oid(OID_CHALLENGE_PASSWORD),
                der::set(&der::utf8_string("synthetic-secret")),
            ]
            .concat(),
        );
        let request = ed25519_request("device", &[attribute]);
        let dump = dump(&request, true);
        let text = joined(&dump);
        assert!(dump.withheld);
        assert!(text.contains("(challengePassword)"));
        assert!(text.contains("SET (challenge password; not shown)"));
        assert!(!text.contains("synthetic"));
        let secret = hex(b"synthetic-secret");
        assert!(!text.contains(&secret[..20]));

        // A preceding element before the OID in the same container must not bypass redaction.
        let preceded = der::sequence(
            &[
                der::null(),
                oid(OID_CHALLENGE_PASSWORD),
                der::set(&der::utf8_string("preceded-secret")),
            ]
            .concat(),
        );
        let request = ed25519_request("device", &[preceded]);
        let dump = self::dump(&request, true);
        let text = joined(&dump);
        assert!(dump.withheld);
        assert!(text.contains("(challengePassword)"));
        assert!(text.contains("SET (challenge password; not shown)"));
        assert!(!text.contains("preceded-secret"));
        let secret = hex(b"preceded-secret");
        assert!(!text.contains(&secret[..20]));
    }

    #[test]
    fn challenge_password_oid_in_non_request_is_not_withheld() {
        let encoding = der::sequence(
            &[
                oid(OID_CHALLENGE_PASSWORD),
                der::set(&der::utf8_string("visible-in-cert")),
            ]
            .concat(),
        );
        let dump = dump(&encoding, false);
        let text = joined(&dump);
        assert!(!dump.withheld);
        assert!(text.contains("(challengePassword)"));
        assert!(text.contains("UTF8String \"visible-in-cert\""));
        assert!(!text.contains("(challenge password; not shown)"));
    }

    #[test]
    fn unusual_and_invalid_values_fall_back_to_hex() {
        let elements: &[(&[u8], &str)] = &[
            (&[0x01, 0x01, 0x05], "BOOLEAN (invalid) 05"),
            (&[0x0a, 0x01, 0x02], "ENUMERATED 2"),
            (&[0x02, 0x00], "INTEGER (empty)"),
            (
                &[0x02, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9],
                "INTEGER 01:02:03:04:05:06:07:08:09",
            ),
            (&[0x03, 0x00], "BIT STRING (invalid, empty)"),
            (&[0x03, 0x02, 0x00, 0x41], "BIT STRING 41"),
            (&[0x04, 0x02, 0x05, 0x05], "OCTET STRING 05:05"),
            (&[0x04, 0x03, 0x30, 0x01, 0x05], "OCTET STRING 30:01:05"),
            (&[0x05, 0x01, 0x00], "NULL 00"),
            (&[0x06, 0x01, 0x80], "OBJECT IDENTIFIER (invalid) 80"),
            (&[0x13, 0x01, 0xff], "PrintableString (invalid) FF"),
            (&[0x12, 0x03, b'1', b'2', b'3'], "NumericString \"123\""),
            (&[0x12, 0x01, 0x00], "NumericString 00"),
            (&[0x14, 0x02, b'h', b'i'], "TeletexString \"hi\""),
            (b"\x16\x03abc", "IA5String \"abc\""),
            (
                b"\x18\x0f20500101000000Z",
                "GeneralizedTime 2050-01-01 00:00:00 UTC (\"20500101000000Z\")",
            ),
            (&[0x1a, 0x01, b'v'], "VisibleString \"v\""),
            (&[0x1e, 0x02, 0x00, b'A'], "BMPString \"A\""),
            (&[0x1c, 0x04, 0, 0, 0, b'A'], "UniversalString 00:00:00:41"),
            (
                &[0x17, 0x03, b'a', b'b', b'c'],
                "UTCTime (invalid) 61:62:63",
            ),
            (&[0x0f, 0x00], "[UNIVERSAL 15] (empty)"),
            (&[0x41, 0x01, b'A'], "[APPLICATION 1] \"A\""),
            (&[0xc2, 0x01, 0x00], "[PRIVATE 2] 00"),
            (&[0xa0, 0x02, 0x02, 0x05], "[0] (malformed)"),
            (&[0x30, 0x00], "SEQUENCE (empty)"),
        ];
        let encoding = der::sequence(
            &elements
                .iter()
                .flat_map(|(raw, _)| *raw)
                .copied()
                .collect::<Vec<_>>(),
        );
        let text = joined(&dump(&encoding, false));
        for (_, expected) in elements {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(text.contains("Could not decode 2 bytes: truncated 02:05"));
    }

    #[test]
    fn deep_nesting_and_huge_values_are_bounded() {
        let mut nested = der::sequence(
            &[
                oid(OID_CHALLENGE_PASSWORD),
                der::set(&der::utf8_string("deep-secret")),
            ]
            .concat(),
        );
        for _ in 0..MAX_DEPTH + 10 {
            nested = der::sequence(&nested);
        }
        let cert_dump = dump(&nested, false);
        assert!(!cert_dump.withheld);
        assert!(joined(&cert_dump).contains("SEQUENCE (nested too deeply; not shown)"));

        let request_dump = dump(&nested, true);
        assert!(request_dump.withheld);
        let request_text = joined(&request_dump);
        assert!(request_text.contains("SEQUENCE (nested too deeply; not shown)"));
        assert!(!request_text.contains("deep-secret"));

        let huge = der::octet_string(&vec![0x11; MAX_LINES * HEX_ROW * 2]);
        let cert_dump = dump(&huge, false);
        assert!(!cert_dump.withheld);
        assert_eq!(cert_dump.lines.len(), MAX_LINES + 1);
        assert_eq!(
            cert_dump.lines.last().unwrap(),
            &format!("Output stopped after {MAX_LINES} lines.")
        );

        let request_dump = dump(&huge, true);
        assert!(request_dump.withheld);
        assert_eq!(request_dump.lines.len(), MAX_LINES + 1);
        assert_eq!(
            request_dump.lines.last().unwrap(),
            &format!("Output stopped after {MAX_LINES} lines.")
        );
    }

    #[test]
    fn line_limit_boundary_and_request_withholding_past_limit() {
        let stop_note = format!("Output stopped after {MAX_LINES} lines.");

        // Exact MAX_LINES elements (1 outer SEQUENCE + MAX_LINES - 1 NULLs): not truncated.
        let exact = der::sequence(&[0x05, 0x00].repeat(MAX_LINES - 1));
        for request in [false, true] {
            let result = dump(&exact, request);
            assert_eq!(result.lines.len(), MAX_LINES, "request={request}");
            assert!(!result.withheld, "request={request}");
            assert_ne!(result.lines.last().unwrap(), &stop_note);
        }

        // MAX_LINES + 1 elements: truncated; withheld only for requests.
        let over = der::sequence(&[0x05, 0x00].repeat(MAX_LINES));
        for request in [false, true] {
            let result = dump(&over, request);
            assert_eq!(result.lines.len(), MAX_LINES + 1, "request={request}");
            assert_eq!(result.withheld, request, "request={request}");
            assert_eq!(result.lines.last().unwrap(), &stop_note);
        }

        // Empty constructed element on line MAX_LINES: not truncated.
        let mut exact_empty_body = [0x05, 0x00].repeat(MAX_LINES - 2);
        exact_empty_body.extend_from_slice(&[0x30, 0x00]);
        let exact_empty = der::sequence(&exact_empty_body);
        for request in [false, true] {
            let result = dump(&exact_empty, request);
            assert_eq!(result.lines.len(), MAX_LINES, "request={request}");
            assert!(!result.withheld, "request={request}");
            assert!(result.lines.last().unwrap().ends_with("SEQUENCE (empty)"));
        }

        // CSR with challenge password and trailing undecodable bytes past MAX_LINES
        // stays truncated and withheld without leaking secret or trailing bytes.
        let challenge_password = der::sequence(
            &[
                oid(OID_CHALLENGE_PASSWORD),
                der::set(&der::utf8_string("synthetic-limit-secret")),
            ]
            .concat(),
        );
        let filler = der::sequence(&[0x05, 0x00].repeat(MAX_LINES));
        let trailing = [0x05, 0x05];

        let mut csr_early_secret =
            ed25519_request("device", &[challenge_password.clone(), filler.clone()]);
        csr_early_secret.extend_from_slice(&trailing);
        let result = dump(&csr_early_secret, true);
        let text = joined(&result);
        assert!(result.withheld);
        assert_eq!(result.lines.len(), MAX_LINES + 1);
        assert_eq!(result.lines.last().unwrap(), &stop_note);
        assert!(text.contains("SET (challenge password; not shown)"));
        assert!(!text.contains("synthetic-limit-secret"));
        assert!(!text.contains(&hex(b"synthetic-limit-secret")[..20]));
        assert!(!text.contains("05:05"));

        // Even when the challenge password and trailing undecodable bytes occur past MAX_LINES,
        // truncation withholds the CSR.
        let mut csr_late_secret = ed25519_request("device", &[filler, challenge_password]);
        csr_late_secret.extend_from_slice(&trailing);
        let result = dump(&csr_late_secret, true);
        let text = joined(&result);
        assert!(result.withheld);
        assert_eq!(result.lines.len(), MAX_LINES + 1);
        assert_eq!(result.lines.last().unwrap(), &stop_note);
        assert!(!text.contains("synthetic-limit-secret"));
        assert!(!text.contains(&hex(b"synthetic-limit-secret")[..20]));
        assert!(!text.contains("05:05"));
    }

    #[test]
    fn oid_and_tag_names_avoid_allocations_for_known_values() {
        assert_eq!(
            oid_name(&ObjectIdentifier::new(&[2, 5, 4, 3]).unwrap()),
            Some("commonName")
        );
        assert_eq!(
            oid_name(&ObjectIdentifier::new(&[2, 5, 29, 19]).unwrap()),
            Some("Basic Constraints")
        );
        assert_eq!(
            oid_name(&ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap()),
            Some("Ed25519")
        );
        assert_eq!(
            oid_name(&ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap()),
            None
        );

        assert_eq!(tag_name(der::SEQUENCE).to_string(), "SEQUENCE");
        assert_eq!(tag_name(Tag::context(3)).to_string(), "[3]");
        assert_eq!(
            tag_name(Tag {
                class: Class::Application,
                constructed: false,
                number: 1,
            })
            .to_string(),
            "[APPLICATION 1]"
        );
        assert_eq!(
            tag_name(Tag {
                class: Class::Private,
                constructed: false,
                number: 2,
            })
            .to_string(),
            "[PRIVATE 2]"
        );
    }
}
