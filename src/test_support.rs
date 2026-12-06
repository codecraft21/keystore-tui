use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use crown::asn1::Asn1Time;

use crate::canonical_path::canonicalize;
use crate::certificate::Summary;
use crate::keystore::{
    CERTIFICATE_TYPE, JCEKS_MAGIC, MAGIC, PRIVATE_KEY_TAG, SECRET_KEY_TAG, TRUSTED_CERT_TAG,
    VERSION_02, digest_of,
};

pub const KEYTOOL_JKS: &[u8] = include_bytes!("../tests/fixtures/trusted-cert.jks");
pub const UNICODE_PASSWORD_JKS: &[u8] = include_bytes!("../tests/fixtures/unicode-password.jks");
pub const UNICODE_ALIAS_JKS: &[u8] = include_bytes!("../tests/fixtures/unicode-alias.jks");
pub const KEYTOOL_JCEKS: &[u8] = include_bytes!("../tests/fixtures/trusted-cert.jceks");
pub const KEYTOOL_REQUEST: &[u8] = include_bytes!("../tests/fixtures/keytool-request.csr");
pub const TRUSTED_CERT_PEM: &[u8] = include_bytes!("../tests/fixtures/trusted-cert.pem");
pub const TRUSTED_CERT_CRT: &[u8] = include_bytes!("../tests/fixtures/trusted-cert.crt");
pub const BUNDLE_PEM: &[u8] = include_bytes!("../tests/fixtures/bundle.pem");
pub const OPENSSL_REQUEST_DER: &[u8] = include_bytes!("../tests/fixtures/openssl-request.der");

/// The DER certificate stored in `KEYTOOL_JKS` under the alias `root-cert`.
pub fn fixture_certificate_der() -> &'static [u8] {
    // Header, tag, alias, timestamp and the "X.509" type precede its length.
    let offset = 12 + 4 + 2 + "root-cert".len() + 8 + 2 + CERTIFICATE_TYPE.len();
    let len = u32::from_be_bytes(KEYTOOL_JKS[offset..offset + 4].try_into().unwrap()) as usize;
    &KEYTOOL_JKS[offset + 4..offset + 4 + len]
}

/// What the entry list shows for the fixture certificate.
pub fn fixture_summary() -> Summary {
    fixture_summary_with_expiry(Asn1Time::new(2036, 10, 9, 19, 48, 29, true).unwrap())
}

/// Builds the fixture certificate summary with a caller-supplied expiry date.
pub fn fixture_summary_with_expiry(not_after: Asn1Time) -> Summary {
    Summary::new(
        "CN=JKS TUI test fixture".into(),
        "EC".into(),
        Some(256),
        Some(not_after),
        vec![],
    )
}

pub struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    pub fn new() -> Self {
        Self::in_directory(&std::env::temp_dir())
    }

    /// Keeps relative-path fixtures on the working directory's drive on Windows.
    pub fn in_working_directory() -> Self {
        Self::in_directory(&std::env::current_dir().unwrap())
    }

    fn in_directory(parent: &Path) -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let path = parent.join(format!(
            "keystore-tui-test-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        // Canonical, as the file browser shows it; Windows may use a short name.
        let path = canonicalize(&path).unwrap();
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// `path` relative to the working directory, for fixtures created with
/// `TestDirectory::in_working_directory`.
pub fn relative_to_working_directory(path: &Path) -> PathBuf {
    let working_directory = canonicalize(&std::env::current_dir().unwrap()).unwrap();
    canonicalize(path)
        .unwrap()
        .strip_prefix(&working_directory)
        .expect("test directories are inside the working directory")
        .to_path_buf()
}

/// Writes a keystore field by field, recording where each length or count
/// lives so tests can corrupt them without re-implementing the parser.
#[derive(Default)]
pub struct Builder {
    body: Vec<u8>,
    pub u32_fields: Vec<usize>,
    pub u16_fields: Vec<usize>,
}

impl Builder {
    pub fn new(version: u32, count: u32) -> Self {
        Self::with_magic(MAGIC, version, count)
    }

    pub fn jceks(version: u32, count: u32) -> Self {
        Self::with_magic(JCEKS_MAGIC, version, count)
    }

    fn with_magic(magic: u32, version: u32, count: u32) -> Self {
        let mut builder = Self::default();
        builder.u32(magic);
        builder.u32(version);
        builder.u32_field(count);
        builder
    }

    fn u32(&mut self, value: u32) {
        self.body.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u32_field(&mut self, value: u32) {
        self.u32_fields.push(self.body.len());
        self.u32(value);
    }

    pub fn raw_string(&mut self, bytes: &[u8]) {
        self.u16_fields.push(self.body.len());
        self.body
            .extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
        self.body.extend_from_slice(bytes);
    }

    pub fn payload(&mut self, bytes: &[u8]) {
        self.u32_field(bytes.len().try_into().unwrap());
        self.body.extend_from_slice(bytes);
    }

    pub fn certificate(&mut self, version: u32) {
        if version == VERSION_02 {
            self.raw_string(CERTIFICATE_TYPE.as_bytes());
        }
        self.payload(b"opaque synthetic certificate");
    }

    /// Writes the tag, alias and creation timestamp every entry starts with.
    pub fn entry_header(&mut self, tag: u32, alias: &[u8]) {
        self.u32(tag);
        self.raw_string(alias);
        self.body.extend_from_slice(&0_u64.to_be_bytes());
    }

    pub fn entry(&mut self, tag: u32, alias: &[u8], version: u32, certificates: u32) {
        self.entry_header(tag, alias);
        if tag == SECRET_KEY_TAG {
            self.body.extend(sealed_secret_key());
            return;
        }
        if tag == PRIVATE_KEY_TAG {
            // Entry listing treats encrypted key bytes as opaque. Do not
            // store an actual private key in the test source or fixtures.
            self.payload(b"synthetic test payload, not a private key");
            self.u32_field(certificates);
        }
        for _ in 0..certificates {
            self.certificate(version);
        }
    }

    pub fn finish(&self, password: &str) -> Vec<u8> {
        let mut data = self.body.clone();
        data.extend_from_slice(&digest_of(password, &self.body));
        data
    }
}

pub fn empty_keystore() -> Vec<u8> {
    Builder::new(VERSION_02, 0).finish("")
}

pub fn mixed_keystore() -> Vec<u8> {
    let mut builder = Builder::new(VERSION_02, 2);
    builder.entry(TRUSTED_CERT_TAG, b"root-cert", VERSION_02, 1);
    builder.entry(PRIVATE_KEY_TAG, b"server-key", VERSION_02, 1);
    builder.finish("changeit")
}

/// Builds display-only certificates using the generated fixture's public SPKI.
/// Signatures remain synthetic; no private key is needed or stored.
pub fn metadata_certificate(
    subject: &str,
    issuer: &str,
    serial: &[u8],
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    signed_metadata_certificate(subject, issuer, serial, extensions, None)
}

/// Like `metadata_certificate`, but claiming an ECDSA with SHA-1 signature.
pub fn sha1_signed_certificate(subject: &str, issuer: &str) -> Vec<u8> {
    use crown::asn1::{der, oid::ObjectIdentifier};
    let algorithm = der::sequence(&der::oid(
        &ObjectIdentifier::new(&[1, 2, 840, 10045, 4, 1]).unwrap(),
    ));
    signed_metadata_certificate(subject, issuer, &[1], &[], Some(&algorithm))
}

fn signed_metadata_certificate(
    subject: &str,
    issuer: &str,
    serial: &[u8],
    extensions: &[Vec<u8>],
    signature_algorithm: Option<&[u8]>,
) -> Vec<u8> {
    use crown::{
        asn1::{Reader, der},
        x509::name::Name,
    };
    let mut certificate = Reader::new(fixture_certificate_der())
        .read_sequence()
        .unwrap();
    let mut tbs = certificate.read_sequence().unwrap();
    tbs.read_raw_tlv().unwrap(); // Version.
    tbs.read_raw_tlv().unwrap(); // Serial.
    let stored_signature = tbs.read_raw_tlv().unwrap();
    let signature = signature_algorithm.unwrap_or(stored_signature);
    tbs.read_raw_tlv().unwrap(); // Issuer.
    let validity = tbs.read_raw_tlv().unwrap();
    tbs.read_raw_tlv().unwrap(); // Subject.
    let spki = tbs.read_raw_tlv().unwrap();
    let mut body = [
        der::explicit(0, &der::integer_i64(2)),
        der::tlv(der::INTEGER, serial),
        signature.to_vec(),
        Name::from_common_name(issuer).encode(),
        validity.to_vec(),
        Name::from_common_name(subject).encode(),
        spki.to_vec(),
    ]
    .concat();
    if !extensions.is_empty() {
        body.extend(der::explicit(3, &der::sequence(&extensions.concat())));
    }
    der::sequence(
        &[
            der::sequence(&body),
            signature.to_vec(),
            der::bit_string(0, &[1, 2, 3]),
        ]
        .concat(),
    )
}

/// A certificate with an Ed25519 key made from the synthetic secret
/// `[key; 32]`, signed with the synthetic secret `[issuer_key; 32]`.
pub fn ed25519_certificate(subject: &str, issuer: &str, key: u8, issuer_key: u8) -> Vec<u8> {
    ed25519_certificate_with_extensions(subject, issuer, key, issuer_key, &[])
}

/// Like `ed25519_certificate`, with v3 extensions appended to the TBS certificate.
pub fn ed25519_certificate_with_extensions(
    subject: &str,
    issuer: &str,
    key: u8,
    issuer_key: u8,
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    use crown::{
        asn1::{Reader, der, oid::ObjectIdentifier},
        ed25519,
        x509::name::Name,
    };
    let mut fixture = Reader::new(fixture_certificate_der())
        .read_sequence()
        .unwrap();
    let mut fields = fixture.read_sequence().unwrap();
    for _ in 0..4 {
        fields.read_raw_tlv().unwrap(); // Version, serial, signature, issuer.
    }
    let validity = fields.read_raw_tlv().unwrap();
    let algorithm = der::sequence(&der::oid(
        &ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap(),
    ));
    let public = ed25519::public_from_secret(&[key; 32]);
    let mut body = [
        der::explicit(0, &der::integer_i64(2)),
        der::integer_i64(i64::from(key)),
        algorithm.clone(),
        Name::from_common_name(issuer).encode(),
        validity.to_vec(),
        Name::from_common_name(subject).encode(),
        der::sequence(&[algorithm.clone(), der::bit_string(0, &public)].concat()),
    ]
    .concat();
    if !extensions.is_empty() {
        body.extend(der::explicit(3, &der::sequence(&extensions.concat())));
    }
    let tbs = der::sequence(&body);
    let signature = ed25519::sign(&[issuer_key; 32], &tbs);
    der::sequence(&[tbs, algorithm, der::bit_string(0, &signature)].concat())
}

/// A Subject Key Identifier X.509 extension carrying `key_id`.
pub fn ski_extension(key_id: &[u8]) -> Vec<u8> {
    use crown::asn1::{der, oid::ObjectIdentifier};
    der::sequence(
        &[
            der::oid(&ObjectIdentifier::new(&[2, 5, 29, 14]).unwrap()),
            der::octet_string(&der::octet_string(key_id)),
        ]
        .concat(),
    )
}

/// A certificate request with these attributes and an Ed25519 key made from
/// the synthetic secret `[7; 32]`, signed with that key.
pub fn ed25519_request(subject: &str, attributes: &[Vec<u8>]) -> Vec<u8> {
    use crown::{
        asn1::{der, oid::ObjectIdentifier},
        ed25519,
        x509::name::Name,
    };
    let algorithm = der::sequence(&der::oid(
        &ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap(),
    ));
    let public = ed25519::public_from_secret(&[7; 32]);
    let info = der::sequence(
        &[
            der::integer_i64(0),
            Name::from_common_name(subject).encode(),
            der::sequence(&[algorithm.clone(), der::bit_string(0, &public)].concat()),
            der::implicit(0, true, &attributes.concat()),
        ]
        .concat(),
    );
    let signature = ed25519::sign(&[7; 32], &info);
    der::sequence(&[info, algorithm, der::bit_string(0, &signature)].concat())
}

/// A JCEKS secret key in the serialized `SealedObject` layout Java writes,
/// with synthetic bytes in place of the encrypted key.
pub fn sealed_secret_key() -> Vec<u8> {
    fn utf(text: &str) -> Vec<u8> {
        [&(text.len() as u16).to_be_bytes()[..], text.as_bytes()].concat()
    }
    fn byte_array(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
    }
    [
        &[0xac, 0xed, 0x00, 0x05, 0x73, 0x72][..],
        &utf("com.sun.crypto.provider.SealedObjectForKeyProtector"),
        &[
            0xcd, 0x57, 0xca, 0x59, 0xe7, 0x30, 0xbb, 0x53, 0x02, 0x00, 0x00, 0x78, 0x72,
        ],
        &utf("javax.crypto.SealedObject"),
        &[
            0x3e, 0x36, 0x3d, 0xa6, 0xc3, 0xb7, 0x54, 0x70, 0x02, 0x00, 0x04, b'[',
        ],
        &utf("encodedParams"),
        &[0x74],
        &utf("[B"),
        b"[",
        &utf("encryptedContent"),
        &[0x71, 0x00, 0x7e, 0x00, 0x02, b'L'],
        &utf("paramsAlg"),
        &[0x74],
        &utf("Ljava/lang/String;"),
        b"L",
        &utf("sealAlg"),
        &[0x71, 0x00, 0x7e, 0x00, 0x03, 0x78, 0x70, 0x75, 0x72],
        &utf("[B"),
        &[
            0xac, 0xf3, 0x17, 0xf8, 0x06, 0x08, 0x54, 0xe0, 0x02, 0x00, 0x00, 0x78, 0x70,
        ],
        &byte_array(b"synthetic parameters"),
        &[0x75, 0x71, 0x00, 0x7e, 0x00, 0x05],
        &byte_array(b"synthetic test payload, not a secret key"),
        &[0x74],
        &utf("PBEWithMD5AndTripleDES"),
        &[0x74],
        &utf("PBEWithMD5AndTripleDES"),
    ]
    .concat()
}

/// A deterministic byte source for salts in tests.
pub struct TestRng(pub u8);

impl crown::rng::Rng for TestRng {
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
    }
}

/// The PKCS #8 encoding of the Ed25519 key made from the synthetic secret
/// `[key; 32]`, as in `ed25519_certificate`.
pub fn ed25519_pkcs8(key: u8) -> Vec<u8> {
    use crown::asn1::{der, oid::ObjectIdentifier};
    der::sequence(
        &[
            der::integer(&[0]),
            der::sequence(&der::oid(
                &ObjectIdentifier::new(&[1, 3, 101, 112]).unwrap(),
            )),
            der::octet_string(&der::octet_string(&[key; 32])),
        ]
        .concat(),
    )
}

/// A PKCS #8 structure around synthetic bytes, not a private key.
pub fn synthetic_pkcs8(content: &[u8]) -> Vec<u8> {
    use crown::asn1::{der, oid::ObjectIdentifier};
    der::sequence(
        &[
            der::integer(&[0]),
            der::sequence(&der::oid(&ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap())),
            der::octet_string(content),
        ]
        .concat(),
    )
}

/// A revocation list signed by the certificate authority `ca`, whose
/// Ed25519 key is made from the synthetic secret `[9; 32]`: number 7, from
/// 2026-01-01 to 2026-01-31, revoking `01A4` for a compromised key and `0F`
/// without a reason.
pub fn ed25519_crl() -> Vec<u8> {
    use crown::x509::extensions::CrlReason;
    let update = |seconds| Asn1Time::from_unix(seconds, true);
    let list = crate::signing::Revocations {
        this_update: update(1_767_225_600),
        next_update: update(1_767_225_600 + 30 * 86_400),
        number: 7,
        revoked: vec![
            (vec![1, 0xa4], Some(CrlReason::KeyCompromise)),
            (vec![0x0f], None),
        ],
    };
    let issuer = crate::signing::Issuer {
        key: &ed25519_pkcs8(9),
        certificate: &ed25519_certificate("ca", "ca", 9, 9),
    };
    crate::signing::revocation_list(&list, &issuer, &mut TestRng(0)).unwrap()
}
