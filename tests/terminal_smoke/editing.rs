//! Deleting entries and saving the keystore.

use std::ffi::OsStr;
use std::fs;

use crate::fixtures::{
    TempDir, certificate_pem, ed25519_certificate, empty_password_fixture, fixture,
    fixture_certificate, key_keystore, key_pair_pem, triage_keystore, with_empty_password_digest,
};
use crate::pty::PtyApp;

/// The certificates of a DER PKCS#7 `SignedData` file, in file order.
fn pkcs7_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    use crown::{
        asn1::{Reader, der, oid},
        pkcs7::ContentInfo,
    };
    let info = ContentInfo::parse(data).unwrap();
    assert!(info.content_type.matches(oid::OID_PKCS7_SIGNED_DATA));
    let mut reader = Reader::new(&info.content);
    let mut signed = reader.read_sequence().unwrap();
    for _ in 0..3 {
        signed.read_raw_tlv().unwrap(); // Version, digests, content.
    }
    assert_eq!(signed.peek_tag().unwrap(), der::Tag::context_constructed(0));
    let mut set = signed.read_implicit_constructed(0).unwrap();
    let mut certificates = Vec::new();
    while !set.is_empty() {
        certificates.push(set.read_raw_tlv().unwrap().to_vec());
    }
    certificates
}

/// SPEC: [Deleting entries](../../docs/SPEC.md#deleting-entries),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn delete_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "w Save | W Save as | p Password"]);
    app.send(b"d");
    app.expect(&["Delete entry 'root-cert'? Press y"]);
    app.send(b"y");
    app.expect(&["Deleted entry 'root-cert'.", "[modified]", "no entries"]);
    // Nothing is written before saving, and quitting asks first.
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"q");
    app.expect(&["Quit without saving the changes?"]);
    app.send(b"n");
    app.expect(&["w Save | W Save as | p Password"]);
    assert_eq!(app.exited(), None);
    app.send(b"W");
    app.expect(&["Save keystore as:"]);
    app.send(b"\x15copy.jks"); // Ctrl+U clears the suggested absolute path.
    app.expect(&["Save keystore as: copy.jks "]);
    app.send(b"\r"); // Saved next to the opened file.
    app.expect(&["Saved"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    // An empty JKS keystore: header, no entries, digest.
    assert_eq!(fs::read(directory.join("copy.jks")).unwrap().len(), 32);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn save_in_place_then_ctrl_c_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert"]);
    app.send(b"w");
    app.expect(&["No changes to save."]);
    app.send(b"dy");
    app.expect(&["[modified]"]);
    app.send(b"w");
    app.expect(&["Saved"]);
    assert_eq!(fs::read(&path).unwrap().len(), 32);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    app.send(b"\x03");
    app.assert_restored();
}

/// SPEC: [Renaming entries](../../docs/SPEC.md#renaming-entries),
/// [Importing certificates](../../docs/SPEC.md#importing-certificates),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn rename_import_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    fs::write(
        directory.join("ca.pem"),
        certificate_pem(&fixture_certificate()),
    )
    .unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "Entry: e Export | c Request | R CA reply"]);
    app.send(b"r");
    app.expect(&["New alias for 'root-cert': root-cert_"]);
    app.send(b"\x15q"); // Ctrl+U clears; `q` is typed, not a quit.
    app.expect(&["New alias for 'root-cert': q_"]);
    app.send(b"\x7fOld-Root\r");
    app.expect(&["Renamed entry 'root-cert' to 'old-root'.", "[modified]"]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "ca.pem"]);
    app.send(b"ca\r");
    app.expect(&["Alias for the imported certificate: jks tui test fixture_"]);
    app.send(b"\x15new-root\r");
    app.expect(&[
        "Imported certificate as 'new-root'.",
        "old-root",
        "2 entries",
    ]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    let saved = fs::read(&path).unwrap();
    assert_eq!(&saved[8..12], &2_u32.to_be_bytes());
    for alias in [&b"old-root"[..], b"new-root"] {
        assert!(saved.windows(alias.len()).any(|window| window == alias));
    }
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Creating a keystore](../../docs/SPEC.md#creating-a-keystore),
/// [Changing the password](../../docs/SPEC.md#changing-the-password),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn create_keystore_change_password_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let mut app = PtyApp::spawn(directory.path(), &[]);
    app.expect(&["Press n to create a JKS, JCEKS, or PKCS12 keystore."]);
    app.send(b"n");
    app.expect(&["New keystore file (.jks, .jceks, or .p12):"]);
    app.send(b"\x15new.jks\r");
    app.expect(&["Password for the new keystore: _"]);
    app.send(b"qwerty"); // Typed, masked, into the password.
    app.expect(&["Password for the new keystore: ******_"]);
    assert!(!directory.join("new.jks").exists());
    app.send(b"\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"qwerty\r");
    app.expect(&["Created the JKS keystore", "no entries", "p Password"]);
    let created = fs::read(directory.join("new.jks")).unwrap();
    assert_eq!(created.len(), 32);

    app.send(b"p");
    app.expect(&["New keystore password: _"]);
    app.send(b"\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"\r");
    app.expect(&["Password changed", "[modified]"]);
    assert_eq!(fs::read(directory.join("new.jks")).unwrap(), created);
    app.send(b"w");
    app.expect(&["Saved"]);
    // The empty password's digest replaces the old one.
    assert_eq!(
        fs::read(directory.join("new.jks")).unwrap(),
        with_empty_password_digest(created[..12].to_vec())
    );
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Creating a keystore](../../docs/SPEC.md#creating-a-keystore),
/// [Importing certificates](../../docs/SPEC.md#importing-certificates),
/// [Writing PKCS12 keystores](../../docs/SPEC.md#writing-pkcs12-keystores),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn create_pkcs12_import_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let certificate = fixture_certificate();
    fs::write(directory.join("ca.pem"), certificate_pem(&certificate)).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[]);
    app.expect(&["No keystore selected"]);
    app.send(b"n");
    app.expect(&["New keystore file (.jks, .jceks, or .p12):"]);
    app.send(b"\x15new.p12\r");
    app.expect(&["Password for the new keystore: _"]);
    app.send(b"secret\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"secret\r");
    app.expect(&["Created the PKCS12 keystore", "no entries"]);
    let empty = fs::read(directory.join("new.p12")).unwrap();
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "ca.pem"]);
    app.send(b"ca\r");
    app.expect(&["Alias for the imported certificate:"]);
    app.send(b"\x15root\r");
    app.expect(&["Imported certificate as 'root'.", "Trusted certificate"]);
    assert_eq!(fs::read(directory.join("new.p12")).unwrap(), empty);
    app.send(b"w");
    app.expect(&["Saved"]);
    // The certificate is stored encrypted.
    let saved = fs::read(directory.join("new.p12")).unwrap();
    assert!(saved.len() > empty.len() + certificate.len());
    assert!(
        !saved
            .windows(certificate.len())
            .any(|window| window == certificate)
    );
    app.send(b"q");
    app.assert_restored();

    // The saved keystore opens again with its password.
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("new.p12")]);
    app.expect(&["Keystore password:"]);
    app.send(b"secret\r");
    app.expect(&["root", "Trusted certificate", "1 entries"]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Changing a key password](../../docs/SPEC.md#changing-a-key-password),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn change_key_password_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("keys.jks");
    let original = key_keystore("keypass");
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "Private key", "P Key password"]);
    app.send(b"P");
    app.expect(&["Current password of key 'server': _"]);
    app.send(b"wrong\r");
    app.expect(&["Incorrect key password."]);
    app.send(b"keypass\r");
    app.expect(&["New password for key 'server': _"]);
    app.send(b"q1\r"); // `q` is typed, masked, into the password.
    app.expect(&["Type the password again: _"]);
    app.send(b"q1\r");
    app.expect(&["Password of key 'server' changed", "[modified]"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    // Everything before the key's new random salt is as it was, and the
    // protected key has the same size.
    let saved = fs::read(&path).unwrap();
    assert_eq!(saved[..56], original[..56]);
    assert_ne!(saved, original);
    assert_eq!(saved.len(), original.len());
    app.send(b"q");
    app.assert_restored();

    // The key now opens with the new password and not the old one.
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "Private key"]);
    app.send(b"P");
    app.expect(&["Current password of key 'server': _"]);
    app.send(b"keypass\r");
    app.expect(&["Incorrect key password."]);
    app.send(b"q1\r");
    app.expect(&["New password for key 'server': _"]);
    app.send(b"\x03");
    app.assert_restored();
}

/// SPEC: [Converting a keystore](../../docs/SPEC.md#converting-a-keystore),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn convert_keystore_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("keys.jks");
    // The key shares the keystore's empty password.
    let original = key_keystore("");
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "Private key"]);
    app.send(b"W");
    app.expect(&["Save keystore as:", "name converts"]);
    // PKCS12 needs a password, so nothing is written.
    app.send(b"\x15keys.p12\r");
    app.expect(&["needs a password that is not empty"]);
    assert!(!directory.join("keys.p12").exists());
    app.send(b"\x15keys.jceks\r");
    // A long temporary path wraps the message, so only its start is expected.
    app.expect(&["Saved", "server", "Private key"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    let converted = fs::read(directory.join("keys.jceks")).unwrap();
    assert_eq!(converted[..4], [0xce; 4]);
    // The converted keystore is the open one, and its key still unlocks
    // with the keystore's password.
    app.send(b"P");
    app.expect(&["New password for key 'server': _"]);
    app.send(b"\x1b");
    // Sent on its own: Esc followed at once by `q` would read as Alt+q.
    app.expect(&["P Key password"]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Converting a keystore](../../docs/SPEC.md#converting-a-keystore),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn convert_keystore_with_separate_key_password_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("keys.jks");
    let original = key_keystore("keypass");
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "Private key"]);
    app.send(b"W");
    app.expect(&["Save keystore as:", "name converts"]);
    app.send(b"\x15keys.jceks\r");
    app.expect(&["Password of key 'server': _"]);
    app.send(b"wrong\r");
    app.expect(&["Incorrect password.", "Password of key 'server': _"]);
    app.send(b"\x1b");
    app.expect(&["Save keystore as:", "keys.jceks"]);
    assert!(!directory.join("keys.jceks").exists());
    app.send(b"\r");
    app.expect(&["Password of key 'server': _"]);
    app.send(b"keypass\r");
    app.expect(&["Saved", "server", "Private key"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    let converted = fs::read(directory.join("keys.jceks")).unwrap();
    assert_eq!(converted[..4], [0xce; 4]);
    // In the converted keystore the key uses the keystore's password.
    app.send(b"P");
    app.expect(&["New password for key 'server': _"]);
    app.send(b"\x1b");
    app.expect(&["P Key password"]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Importing key pairs](../../docs/SPEC.md#importing-key-pairs),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn import_key_pair_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    fs::write(directory.join("pair.pem"), key_pair_pem()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "Entry: e Export | c Request | R CA reply"]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "pair.pem"]);
    app.send(b"pair\r");
    app.expect(&["Alias for the imported key pair: imported_"]);
    app.send(b"\r");
    app.expect(&[
        "Imported key pair as 'imported'.",
        "Private key",
        "Ed25519",
        "[modified]",
    ]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    let saved = fs::read(&path).unwrap();
    assert_eq!(&saved[8..12], &2_u32.to_be_bytes());
    // The key is written protected, never as it was read.
    let secret = [7_u8; 32];
    assert!(!saved.windows(32).any(|window| window == secret));
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Generating key pairs](../../docs/SPEC.md#generating-key-pairs),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn generate_key_pair_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&[
        "root-cert",
        "Keystore: n New | g Generate | G Secret key | i Import",
    ]);
    app.send(b"g");
    app.expect(&["Generate key pair", "< EC P-256 >", "Left/Right Change"]);
    // Three steps right of EC P-256 is Ed25519.
    app.send(b"\x1b[C\x1b[C\x1b[C");
    app.expect(&["< Ed25519 >"]);
    // Enter without a common name points at that field.
    app.send(b"\r");
    app.expect(&["A common name is required."]);
    // `q` is typed into the name, not a quit.
    app.send(b"q.smoke\r");
    app.expect(&["Alias for the generated key pair: q.smoke_"]);
    app.send(b"\r");
    app.expect(&[
        "Generated Ed25519 key pair 'q.smoke'.",
        "Private key",
        "Ed25519",
        "[modified]",
    ]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    let saved = fs::read(&path).unwrap();
    assert_eq!(&saved[8..12], &2_u32.to_be_bytes());
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Generating key pairs](../../docs/SPEC.md#generating-key-pairs),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn cancel_key_pair_generation_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "g Generate"]);
    // One step left of EC P-256 is RSA 4096, which takes a while.
    app.send(b"g\x1b[D\x1b[Bslow.smoke\r");
    app.expect(&["Alias for the generated key pair: slow.smoke_"]);
    app.send(b"\r");
    app.expect(&[
        "Generating RSA 4096 key pair 'slow.smoke'...",
        "Esc Cancel | Ctrl+C Quit",
    ]);
    // `q` is ignored while waiting; Esc cancels.
    app.send(b"q\x1b");
    app.expect(&["Generating RSA 4096 key pair 'slow.smoke' was cancelled."]);
    // Nothing was added, so quitting does not ask.
    app.send(b"q");
    app.assert_restored();
    assert_eq!(fs::read(&path).unwrap(), original);
}

/// SPEC: [Making certificate requests](../../docs/SPEC.md#making-certificate-requests),
/// [Generating key pairs](../../docs/SPEC.md#generating-key-pairs),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn make_certificate_request_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "c Request"]);
    // A trusted certificate has no key to sign with.
    app.send(b"c");
    app.expect(&["Only a private key can sign a certificate request."]);
    // Three steps right of EC P-256 is Ed25519.
    app.send(b"g\x1b[C\x1b[C\x1b[C\x1b[Bq.smoke\r");
    app.expect(&["Alias for the generated key pair: q.smoke_"]);
    app.send(b"\r");
    app.expect(&["Generated Ed25519 key pair 'q.smoke'."]);
    app.send(b"c");
    app.expect(&["Certificate request for 'q.smoke'", "q.smoke_"]);
    app.send(b"\r");
    app.expect(&["Save certificate request as:", "A .der name saves DER"]);
    // `q` is typed into the name, not a quit.
    app.send(b"\x15q.csr\r");
    app.expect(&["Saved a certificate request for 'q.smoke' to"]);
    let request = fs::read_to_string(directory.join("q.csr")).unwrap();
    assert!(request.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    // The request changed nothing; the generated key is still unsaved.
    app.send(b"q");
    app.expect(&["Quit without saving the changes?"]);
    app.send(b"y");
    app.assert_restored();
}

/// SPEC: [Importing a CA reply](../../docs/SPEC.md#importing-a-ca-reply),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn import_ca_reply_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    fs::write(directory.join("pair.pem"), key_pair_pem()).unwrap();
    // The reply: the key's certificate issued by a CA, then the CA's own.
    let reply = certificate_pem(&ed25519_certificate("imported", "smoke ca", 7, 9))
        + &certificate_pem(&ed25519_certificate("smoke ca", "smoke ca", 9, 9));
    fs::write(directory.join("reply.pem"), reply).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "R CA reply"]);
    app.send(b"R");
    app.expect(&["Only a private key takes a CA reply"]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "pair.pem"]);
    app.send(b"pair\r");
    app.expect(&["Alias for the imported key pair: imported_"]);
    app.send(b"\r");
    app.expect(&["Imported key pair as 'imported'."]);
    app.send(b"R");
    app.expect(&["CA reply for 'imported'", "reply.pem"]);
    app.send(b"reply\r");
    app.expect(&["Replaced the certificate chain of 'imported' with the 2 certificates"]);
    app.send(b"w");
    app.expect(&["Saved"]);
    let saved = fs::read(&path).unwrap();
    assert!(saved.windows(8).any(|window| window == b"smoke ca"));
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Editing a certificate chain](../../docs/SPEC.md#editing-a-certificate-chain),
/// [Importing a CA reply](../../docs/SPEC.md#importing-a-ca-reply),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn edit_chain_save_and_ctrl_c_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    fs::write(directory.join("pair.pem"), key_pair_pem()).unwrap();
    let ca = certificate_pem(&ed25519_certificate("smoke ca", "smoke ca", 9, 9));
    let reply = certificate_pem(&ed25519_certificate("imported", "smoke ca", 7, 9));
    fs::write(directory.join("ca.pem"), &ca).unwrap();
    fs::write(directory.join("reply.pem"), reply + &ca).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "C Chain"]);
    app.send(b"C");
    app.expect(&["Only a private key has a certificate chain to edit."]);
    app.send(b"ipair\r");
    app.expect(&["Alias for the imported key pair: imported_"]);
    app.send(b"\r");
    app.expect(&["Imported key pair as 'imported'."]);
    app.send(b"Rreply\r");
    app.expect(&["Replaced the certificate chain of 'imported' with the 2 certificates"]);
    app.send(b"C");
    app.expect(&["Chain of 'imported': 2 certificates", "x Remove last"]);
    // `q` does nothing here; `x` following it proves the app stayed open.
    app.send(b"qx");
    app.expect(&["Removed 'smoke ca' from the chain of 'imported'."]);
    assert_eq!(app.exited(), None);
    app.send(b"C");
    app.expect(&["Chain of 'imported': 1 certificate"]);
    app.send(b"a");
    app.expect(&["Certificate to append to the chain of 'imported'", "ca.pem"]);
    app.send(b"ca\r");
    app.expect(&["Appended 'smoke ca' to the chain of 'imported'."]);
    app.send(b"w");
    app.expect(&["Saved"]);
    assert!(
        fs::read(&path)
            .unwrap()
            .windows(8)
            .any(|window| window == b"smoke ca")
    );
    app.send(b"\x03");
    app.assert_restored();
}

/// SPEC: [Exporting private keys](../../docs/SPEC.md#exporting-private-keys),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn export_private_key_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("keys.jks");
    let original = key_keystore("");
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "e Export"]);
    app.send(b"e");
    app.expect(&["Export key to:", ".key .p8 Key only"]);
    // `q` is typed into the name, not a quit.
    app.send(b"\x15q.key\r");
    app.expect(&["Password for the exported key: _", "Empty: unencrypted"]);
    app.send(b"secret\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"secret\r");
    app.expect(&["Exported key 'server' to"]);
    let exported = fs::read_to_string(directory.join("q.key")).unwrap();
    assert!(exported.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Exporting private keys](../../docs/SPEC.md#exporting-private-keys),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn export_unencrypted_private_key_confirmation_and_quit_restores_terminal() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new();
    let path = directory.join("keys.jks");
    let original = key_keystore("");
    fs::write(&path, &original).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("keys.jks")]);
    app.expect(&["server", "e Export"]);

    // Declining the confirmation writes nothing.
    app.send(b"e");
    app.expect(&["Export key to:", ".key .p8 Key only"]);
    app.send(b"\x15plain.key\r");
    app.expect(&["Password for the exported key: _", "Empty: unencrypted"]);
    app.send(b"\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"\r");
    app.expect(&["Write the private key 'server' unencrypted?"]);
    app.send(b"n");
    app.expect(&["e Export"]);
    assert!(!directory.join("plain.key").exists());

    // Confirming with `y` writes the plain PKCS #8 key with 0600 permissions.
    app.send(b"e");
    app.expect(&["Export key to:"]);
    app.send(b"\x15plain.key\r");
    app.expect(&["Password for the exported key: _", "Empty: unencrypted"]);
    app.send(b"\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"\r");
    app.expect(&["Write the private key 'server' unencrypted?"]);
    app.send(b"y");
    app.expect(&["Exported key 'server' to"]);
    let exported_path = directory.join("plain.key");
    let exported = fs::read_to_string(&exported_path).unwrap();
    assert!(exported.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(
        fs::metadata(&exported_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Copying entries from another keystore](../../docs/SPEC.md#copying-entries-from-another-keystore),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn copy_entries_save_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    fs::write(directory.join("triage.jks"), triage_keystore()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "i Import"]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "triage.jks"]);
    app.send(b"triage\r");
    app.expect(&["Password of 'triage.jks': _"]);
    app.send(b"\r");
    app.expect(&[
        "Import entries from 'triage.jks'",
        "> [ ] alpha | Trusted certificate",
        "[ ] zeta-soon",
    ]);
    // `q` does not quit while the list is open.
    app.send(b"qj ");
    app.expect(&["> [x] beta-quit"]);
    app.send(b"a");
    app.expect(&["[x] alpha", "[x] zeta-soon"]);
    app.send(b"\r");
    app.expect(&["Imported 3 entries from 'triage.jks'.", "[modified]"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    assert_eq!(&fs::read(&path).unwrap()[8..12], &4_u32.to_be_bytes());
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Copying entries from another keystore](../../docs/SPEC.md#copying-entries-from-another-keystore),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn copy_key_with_separate_password_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    let original = empty_password_fixture();
    fs::write(&path, &original).unwrap();
    fs::write(directory.join("keys.jks"), key_keystore("keypass")).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "i Import"]);
    // A single-entry source skips the list and asks for the key's password.
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "keys.jks"]);
    app.send(b"keys\r");
    app.expect(&["Password of 'keys.jks': _"]);
    app.send(b"\r");
    app.expect(&["Password of key 'server': _"]);
    app.send(b"wrong\r");
    app.expect(&["Incorrect password.", "Password of key 'server': _"]);
    // Esc cancels the copy without importing anything.
    app.send(b"\x1b");
    app.expect(&["root-cert", "i Import"]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file", "keys.jks"]);
    app.send(b"keys\r");
    app.expect(&["Password of 'keys.jks': _"]);
    app.send(b"\r");
    app.expect(&["Password of key 'server': _"]);
    app.send(b"keypass\r");
    app.expect(&["Alias for the imported key pair: server_"]);
    app.send(b"\r");
    app.expect(&["Imported key pair as 'server'.", "[modified]"]);
    assert_eq!(fs::read(&path).unwrap(), original);
    app.send(b"w");
    app.expect(&["Saved"]);
    assert_eq!(&fs::read(&path).unwrap()[8..12], &2_u32.to_be_bytes());
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Signing certificates](../../docs/SPEC.md#signing-certificates),
/// [Generating key pairs](../../docs/SPEC.md#generating-key-pairs),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn sign_request_and_key_pair_then_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    fs::copy(fixture("keytool-request.csr"), directory.join("device.csr")).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "C Chain | S Sign | r Rename"]);
    // A trusted certificate has no key to sign with.
    app.send(b"S");
    app.expect(&["Only a private key can sign certificates."]);
    // A certificate authority: Up from the first field is the purpose, and
    // four steps right of None is the authority.
    app.send(b"g\x1b[A\x1b[C\x1b[C\x1b[C\x1b[C");
    app.expect(&["< Certificate authority >"]);
    app.send(b"\x1b[B\x1b[Bsmoke ca\r");
    app.expect(&["Alias for the generated key pair: smoke ca_"]);
    app.send(b"\x15ca\r");
    app.expect(&["Generated EC P-256 key pair 'ca'.", "[modified]"]);

    app.send(b"S");
    app.expect(&["Sign with 'ca':", "r Request file | g New key pair"]);
    // `q` is not a quit here, and does nothing; `r` following it proves the app stayed open.
    app.send(b"qr");
    app.expect(&["Certificate request to sign with 'ca'", "device.csr"]);
    assert_eq!(app.exited(), None);
    app.send(b"device\r");
    app.expect(&[
        "Sign request with 'ca'",
        "CN=CSR TUI test fixture",
        "[x] Subject Alternative Name: DNS: csr.example.test",
        "Left/Right Space Change",
    ]);
    app.send(b"\r");
    app.expect(&["Save certificate as:", "A .p7b/.p7c name saves PKCS#7"]);
    app.send(b"\x15q.pem\r"); // Ctrl+U clears the suggested absolute path.
    app.expect(&["Signed the request in 'device.csr' with 'ca'"]);
    let saved = fs::read_to_string(directory.join("q.pem")).unwrap();
    assert_eq!(saved.matches("-----BEGIN CERTIFICATE-----").count(), 2);

    // Save a PKCS#7 CA reply as .p7b.
    app.send(b"Srdevice\r\r");
    app.expect(&["Save certificate as:"]);
    app.send(b"\x15reply.p7b\r");
    app.expect(&["Signed the request in 'device.csr' with 'ca'"]);
    // It holds a new certificate for the request first, then the CA.
    let pem_chain = crown::asn1::pem::parse(&saved).unwrap();
    let ca = &pem_chain[1].data;
    let p7b = pkcs7_certificates(&fs::read(directory.join("reply.p7b")).unwrap());
    assert_eq!(p7b.len(), 2);
    assert_eq!(&p7b[1], ca);
    assert_ne!(&p7b[0], ca);
    assert_ne!(p7b[0], pem_chain[0].data, "a newly signed certificate");

    app.send(b"Sg");
    app.expect(&["Generate key pair signed by 'ca'"]);
    app.send(b"\x1b[Bleaf.smoke\r\r");
    app.expect(&["Generated EC P-256 key pair 'leaf.smoke', signed by 'ca'."]);
    app.send(b"w");
    app.expect(&["Saved"]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Signing certificates](../../docs/SPEC.md#signing-certificates),
/// [Revocation lists](../../docs/SPEC.md#revocation-lists),
/// [Signature checks](../../docs/SPEC.md#signature-checks),
/// [Certificate files](../../docs/SPEC.md#certificate-files),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn sign_revocation_list_read_it_back_and_quit_restores_terminal() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "C Chain | S Sign | r Rename"]);
    // A certificate authority, as in the test above.
    app.send(b"g\x1b[A\x1b[C\x1b[C\x1b[C\x1b[C\x1b[B\x1b[Bsmoke ca\r");
    app.expect(&["Alias for the generated key pair: smoke ca_"]);
    app.send(b"\x15ca\r");
    app.expect(&["Generated EC P-256 key pair 'ca'."]);
    app.send(b"w");
    app.expect(&["Saved"]);

    // Export the CA certificate to pair with the revocation list later.
    app.send(b"\rx");
    app.expect(&["Save certificate to:"]);
    app.send(b"\x15ca.pem\r");
    app.expect(&["Saved certificate to"]);
    app.send(b"\x1b");
    app.expect(&["2 entries | Sort: alias", "ca", "Private key", "S Sign"]);

    app.send(b"S");
    app.expect(&["Sign with 'ca':", "l Revocation list"]);
    app.send(b"l");
    app.expect(&["Revocation list signed by 'ca'", "CRL number           1"]);
    // `q` is typed, and is no serial number.
    app.send(b"q\r");
    app.expect(&["'q' is not a serial number"]);
    app.send(b"\x7f01a4=keyCompromise\r");
    app.expect(&["Save revocation list as:"]);
    app.send(b"\x15q.crl\r"); // Ctrl+U clears the suggested absolute path.
    app.expect(&["Signed a revocation list of 1 certificate with 'ca'"]);
    let saved = fs::read_to_string(directory.join("q.crl")).unwrap();
    assert!(saved.starts_with("-----BEGIN X509 CRL-----\n"));

    // A standalone CRL opens into its details without an issuer certificate.
    app.send(b"oq.crl\r");
    app.expect(&[
        "Revocation list details",
        "Issuer: CN=smoke ca",
        "[unchecked]",
        "x Export revocation list",
    ]);
    app.send(b"\x1b[F"); // End scrolls to the revoked certificates.
    app.expect(&["Serial Number: 0x01A4", "Reason Code: keyCompromise"]);
    app.send(b"\x1b");
    app.expect(&["1 entries | Sort: alias"]);

    // Paired with its issuer certificate in a PEM bundle, the CRL signature verifies.
    let ca_pem = fs::read_to_string(directory.join("ca.pem")).unwrap();
    fs::write(directory.join("bundle.pem"), format!("{saved}{ca_pem}")).unwrap();
    app.send(b"obundle.pem\r");
    app.expect(&["2 entries | Sort: alias", "Revocation list"]);
    app.send(b"\r");
    app.expect(&[
        "Revocation list details",
        "CN=smoke ca [verified]",
        "Signature: verified with the public key of CN=smoke ca.",
    ]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Secret keys](../../docs/SPEC.md#secret-keys),
/// [Creating a keystore](../../docs/SPEC.md#creating-a-keystore),
/// [Saving](../../docs/SPEC.md#saving),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn generate_and_export_secret_key_then_quit_restores_terminal() {
    let directory = TempDir::new();
    let mut app = PtyApp::spawn(directory.path(), &[]);
    app.expect(&["No keystore selected"]);
    app.send(b"n");
    app.expect(&["New keystore file"]);
    app.send(b"\x15q.p12\r");
    app.expect(&["Password for the new keystore:"]);
    app.send(b"smoke-pw\rsmoke-pw\r");
    app.expect(&["Created the PKCS12 keystore", "G Secret key"]);

    app.send(b"G");
    app.expect(&["New secret key: < AES (256 bits) >", "i Import from file"]);
    // `q` is not a quit here, and does nothing.
    app.send(b"q\x1b[D");
    app.expect(&["< AES (192 bits) >"]);
    assert_eq!(app.exited(), None);
    app.send(b"\r");
    app.expect(&["Alias for the generated secret key: aes_"]);
    app.send(b"\r");
    app.expect(&[
        "Generated AES (192 bits) secret key 'aes'.",
        "Secret key",
        "[modified]",
    ]);
    app.send(b"w");
    app.expect(&["Saved"]);

    app.send(b"e");
    app.expect(&["Export secret key to:", ".hex .txt Hex digits"]);
    app.send(b"\x15q.hex\r");
    app.expect(&["Write the secret key 'aes' unencrypted?"]);
    app.send(b"y");
    app.expect(&["Exported the AES secret key 'aes' (192 bits) to"]);
    let exported = fs::read_to_string(directory.join("q.hex")).unwrap();
    assert_eq!(exported.trim_end().len(), 48);
    assert!(
        exported
            .trim_end()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Exporting private keys](../../docs/SPEC.md#exporting-private-keys),
/// [Importing key pairs](../../docs/SPEC.md#importing-key-pairs),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn export_and_import_legacy_openssl_pem_restores_terminal() {
    let directory = TempDir::new();
    let mut app = PtyApp::spawn(directory.path(), &[]);
    app.expect(&["No keystore selected"]);
    app.send(b"n");
    app.expect(&["New keystore file"]);
    app.send(b"\x15store.p12\r");
    app.expect(&["Password for the new keystore:"]);
    app.send(b"smoke-pw\rsmoke-pw\r");
    app.expect(&["Created the PKCS12 keystore"]);

    // Generate an EC P-256 key pair (the default) so legacy OpenSSL PEM export is available.
    app.send(b"g");
    app.expect(&["Generate key pair", "EC P-256"]);
    app.send(b"\tlegacy-ec\r");
    app.expect(&["Alias for the generated key pair: legacy-ec_"]);
    app.send(b"\r");
    app.expect(&["Generated EC P-256 key pair 'legacy-ec'."]);

    // Export as encrypted legacy OpenSSL PEM (.pem includes the certificate).
    app.send(b"e");
    app.expect(&["Export key to:"]);
    app.send(b"\x15legacy.pem\t");
    app.expect(&["Export key to (OpenSSL):", "Tab PKCS #8"]);
    app.send(b"\r");
    app.expect(&["Password for the exported key: _"]);
    app.send(b"legacypw\r");
    app.expect(&["Type the password again: _"]);
    app.send(b"legacypw\r");
    app.expect(&["Legacy OpenSSL PEM uses weaker MD5 key derivation."]);
    app.send(b"y");
    app.expect(&["Exported key 'legacy-ec' to"]);

    let exported = fs::read_to_string(directory.join("legacy.pem")).unwrap();
    assert!(exported.starts_with(
        "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,"
    ));
    assert!(exported.contains("-----BEGIN CERTIFICATE-----"));

    // Delete the entry and re-import it from the encrypted legacy PEM file.
    app.send(b"dy");
    app.expect(&["Deleted entry 'legacy-ec'."]);
    app.send(b"i");
    app.expect(&["Import certificate or key pair from file"]);
    app.send(b"legacy.pem\r");
    app.expect(&["Password of 'legacy.pem': _"]);
    app.send(b"legacypw\r");
    app.expect(&["Alias for the imported key pair: legacy-ec_"]);
    app.send(b"\r");
    app.expect(&["Imported key pair as 'legacy-ec'."]);

    app.send(b"\x03");
    app.assert_restored();
}
