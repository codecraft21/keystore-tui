//! The entry detail view and its panes.

use std::ffi::OsStr;
use std::fs;

use crate::fixtures::{TempDir, empty_password_fixture, fixture_certificate};
use crate::pty::PtyApp;

/// SPEC: [Offline chain diagnostics](../../docs/SPEC.md#offline-chain-diagnostics).
#[test]
fn chain_diagnostics_navigation() {
    let directory = TempDir::new();
    fs::write(directory.join("certificate.der"), fixture_certificate()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("certificate.der")]);
    app.expect(&["Certificate details", "[verified]"]);
    app.send(b"d");
    app.expect(&[
        "Chain diagnostics",
        "Trust: not checked",
        "Revocation: not checked",
        "Revocation: UNKNOWN (no revocation list supplied).",
        "Path: '",
    ]);
    app.resize(60, 24);
    app.send(b"\x1b[F");
    app.expect(&["self-issued; trust not checked"]);
    app.send(b"d");
    app.expect(&["Certificate details", "Subject:"]);
    app.send(b"\x1b");
    app.expect(&["1 entries | Sort: alias"]);
    app.send(b"q");
    app.assert_restored();
}

/// SPEC: [Offline chain diagnostics](../../docs/SPEC.md#offline-chain-diagnostics),
/// [Signing certificates](../../docs/SPEC.md#signing-certificates),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn chain_diagnostics_local_crl_check() {
    let directory = TempDir::new();
    let path = directory.join("store.jks");
    fs::write(&path, empty_password_fixture()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("store.jks")]);
    app.expect(&["root-cert", "C Chain | S Sign | r Rename"]);

    // Generate a CA key pair.
    app.send(b"g\x1b[A\x1b[C\x1b[C\x1b[C\x1b[C\x1b[B\x1b[Bsmoke ca\r");
    app.expect(&["Alias for the generated key pair: smoke ca_"]);
    app.send(b"\x15ca\r");
    app.expect(&["Generated EC P-256 key pair 'ca'."]);

    // Generate a leaf key pair, create a CSR, sign it with explicit serial 01A4,
    // and import the CA reply so the leaf has a 2-cert chain [leaf, ca].
    app.send(b"g\x1b[Bleaf.smoke\r");
    app.expect(&["Alias for the generated key pair: leaf.smoke_"]);
    app.send(b"\x15leaf\r");
    app.expect(&["Generated EC P-256 key pair 'leaf'."]);
    app.send(b"c\r");
    app.expect(&["Save certificate request as:"]);
    app.send(b"\x15leaf.csr\r");
    app.expect(&["Saved a certificate request for 'leaf' to"]);

    // Select 'ca' (first entry in alphabetical order: ca, leaf, root-cert).
    app.send(b"\x1b[A");
    app.expect(&["ca", "Private key"]);
    app.send(b"Sr");
    app.expect(&["Certificate request to sign with 'ca'"]);
    app.send(b"leaf.csr\r");
    app.expect(&["Sign request with 'ca'"]);
    // Move from Validity (field 0) to Serial number (field 1), enter 01A4, submit.
    app.send(b"\x1b[B01a4\r");
    app.expect(&["Save certificate as:"]);
    app.send(b"\x15leaf-issued.pem\r");
    app.expect(&["Signed the request in 'leaf.csr' with 'ca'"]);

    // Sign a current CRL revoking 0x01A4 with reason keyCompromise.
    app.send(b"Sl");
    app.expect(&["Revocation list signed by 'ca'"]);
    app.send(b"01a4=keyCompromise\r");
    app.expect(&["Save revocation list as:"]);
    app.send(b"\x15ca.crl\r");
    app.expect(&["Signed a revocation list of 1 certificate with 'ca'"]);

    // Sign a clean CRL with no revoked serials so we can also verify NOT REVOKED.
    app.send(b"Sl");
    app.expect(&["Revocation list signed by 'ca'"]);
    app.send(b"\r");
    app.expect(&["Save revocation list as:"]);
    app.send(b"\x15clean.crl\r");
    app.expect(&["Signed a revocation list of 0 certificates with 'ca'"]);

    // Sign an out-of-date CRL (This Update / Next Update in the past).
    app.send(b"Sl");
    app.expect(&["Revocation list signed by 'ca'"]);
    app.send(b"01a4=superseded\t\x152020-01-01 00:00:00\t\x152020-01-31 00:00:00\r");
    app.expect(&["Save revocation list as:"]);
    app.send(b"\x15stale.crl\r");
    app.expect(&["Signed a revocation list of 1 certificate with 'ca'"]);

    // Import the issued chain onto 'leaf'.
    app.send(b"\x1b[B");
    app.send(b"R");
    app.expect(&["CA reply for 'leaf'"]);
    app.send(b"leaf-issued.pem\r");
    app.expect(&["Replaced the certificate chain of 'leaf'"]);

    // Open 'leaf' details, enter Chain diagnostics, and check against ca.crl.
    app.send(b"\r");
    app.expect(&["Certificate hierarchy", "CN=smoke ca", "CN=leaf.smoke"]);
    app.send(b"d");
    app.expect(&[
        "Chain diagnostics",
        "l Check CRL",
        "Revocation: not checked.",
        "Revocation: UNKNOWN (no revocation list supplied).",
    ]);
    app.send(b"l");
    app.expect(&["Choose revocation list (CRL)"]);
    app.send(b"ca.crl\r");
    app.expect(&[
        "Trust: not checked.",
        "CRL signature: verified with the public key of Certificate 2 (CN=smoke ca)",
        "Revocation summary: 1 certificate REVOKED (Certificate 1 (CN=leaf.smoke),",
        "0x01A4).",
        "CRL freshness: current",
        "l/L Check/Clear CRL",
        "x Export certificate",
    ]);
    app.send(b"\x1b[F");
    app.expect(&[
        "Revocation: REVOKED (serial 0x01A4) on",
        "reason: keyCompromise",
        "Revocation: UNKNOWN (this certificate is the CRL issuer).",
    ]);

    // Switch to the clean CRL and confirm NOT REVOKED for leaf and UNKNOWN for CA.
    app.send(b"l");
    app.expect(&["Choose revocation list (CRL)"]);
    app.send(b"clean.crl\r");
    app.expect(&["CRL freshness: current"]);
    app.send(b"\x1b[F");
    app.expect(&[
        "Revocation: NOT REVOKED (serial 0x01A4 not listed in this CRL).",
        "Revocation: UNKNOWN (this certificate is the CRL issuer).",
    ]);

    // Switch to the stale CRL and confirm it reports out of date (past Next Update)
    // and keeps the revoked summary visible near the top of the report.
    app.send(b"l");
    app.expect(&["Choose revocation list (CRL)"]);
    app.send(b"stale.crl\r");
    app.expect(&[
        "Revocation summary: 1 certificate REVOKED (Certificate 1 (CN=leaf.smoke),",
        "0x01A4).",
        "out of date (past Next Update 2020-01-31 00:00:00 UTC)",
    ]);
    app.send(b"\x1b[F");
    app.expect(&[
        "Revocation: REVOKED (serial 0x01A4) on",
        "reason: superseded",
    ]);

    // Clear the CRL check with `L`.
    app.send(b"L");
    app.expect(&[
        "Revocation: not checked.",
        "Revocation: UNKNOWN (no revocation list supplied).",
        "Cleared revocation list check.",
    ]);

    app.send(b"\x03");
    app.assert_restored();
}

/// SPEC: [ASN.1 and PEM views](../../docs/SPEC.md#asn1-and-pem-views).
#[test]
fn asn1_and_pem_panes() {
    let directory = TempDir::new();
    fs::write(directory.join("certificate.der"), fixture_certificate()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[OsStr::new("certificate.der")]);
    app.expect(&["Certificate details", "a ASN.1 | p PEM"]);
    app.send(b"a");
    app.expect(&[
        "Certificate ASN.1 [focused]",
        "SEQUENCE (3 elements)",
        "(commonName)",
    ]);
    app.send(b"p");
    app.expect(&["Certificate PEM [focused]", "-----BEGIN CERTIFICATE-----"]);
    app.send(b"p");
    app.expect(&["Certificate details [focused]", "Subject:"]);
    app.send(b"q");
    app.assert_restored();
}

fn exercise(exit_key: &[u8]) {
    // This fixture contains only a generated public certificate. Its integrity
    // digest is recomputed for an empty password, avoiding password input.
    let directory = TempDir::new();
    fs::write(directory.join("entry.jks"), empty_password_fixture()).unwrap();
    let mut app = PtyApp::spawn(directory.path(), &[]);
    app.open_from_picker("entry.jks");
    app.expect(&["root-cert", "Expires"]);
    app.send(b"\r");
    app.expect(&["Certificate hierarchy", "Version: 3", "[verified]"]);
    app.send(b"\t");
    app.expect(&["Certificate details [focused]"]);
    app.send(b"\x1b[F"); // End scrolls to the fingerprint and extensions.
    app.expect(&[
        "Signature: verified with its own public key (self-signed).",
        "Fingerprint (SHA-256)",
        "Extensions:",
        "Subject Key Identifier (2.5.29.14)",
    ]);
    app.send(b"f");
    app.expect(&["Fingerprint (SHA-1)"]);
    app.send(b"\x1b[H"); // Home restores the top fields.
    app.expect(&["Version: 3"]);
    app.resize(40, 8);
    app.expect(&["Resize terminal"]);
    app.resize(100, 30);
    app.expect(&["Certificate hierarchy", "Version: 3"]);
    app.send(b"\x1b");
    app.expect(&["root-cert", "Expires"]);
    app.send(b"\r");
    app.expect(&["Certificate hierarchy"]);
    app.send(exit_key);
    app.assert_restored();
}

/// SPEC: [Entry details](../../docs/SPEC.md#entry-details),
/// [Extensions](../../docs/SPEC.md#extensions),
/// [Signature checks](../../docs/SPEC.md#signature-checks),
/// [Small terminals](../../docs/SPEC.md#small-terminals),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn quit_restores_terminal() {
    exercise(b"q");
}

/// SPEC: [Entry details](../../docs/SPEC.md#entry-details),
/// [Extensions](../../docs/SPEC.md#extensions),
/// [Signature checks](../../docs/SPEC.md#signature-checks),
/// [Small terminals](../../docs/SPEC.md#small-terminals),
/// [Quitting and terminal restoration](../../docs/SPEC.md#quitting-and-terminal-restoration).
#[test]
fn ctrl_c_restores_terminal() {
    exercise(b"\x03");
}
