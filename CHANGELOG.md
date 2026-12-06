# Changelog

All notable changes to keystore-tui are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## 1.2.0

- Show an explicit per-certificate revocation status (`REVOKED`, `NOT REVOKED`,
  or `UNKNOWN`) for every certificate in offline chain diagnostics, including
  `UNKNOWN` when no CRL is supplied, the certificate is the CRL issuer or was
  issued by a different issuer, or CRL signature/scope applicability cannot be
  established, while preserving the trust disclaimer, CRL freshness warnings,
  and revocation date/reason details.
- Check a stored certificate chain offline against a local CRL file in chain
  diagnostics (`l` to choose a PEM or DER CRL, `L` to clear): verifies the CRL
  signature against a matching issuer certificate in the stored chain before
  checking issued serial numbers, displays revocation date and reason for listed
  serials, reports lists past `Next Update` (or before `This Update` / missing
  `Next Update`), marks unlisted certificates that expired before `This Update`
  as `UNKNOWN` unless a valid, non-critical `ExpiredCertsOnCRL` extension
  covers retention, and accounts for issuer/key identity (`cRLSign`, AKI/SKI),
  incomplete or malformed chains, and CRL scope/critical extensions (Delta CRLs,
  Issuing Distribution Point restrictions, and indirect CRLs) while keeping the
  existing trust disclaimer and offline operation.
- Verify certificate revocation list (CRL) signatures offline when an issuer
  certificate is available (such as in a PEM file holding both a revocation list
  and its issuer certificate, matching by issuer name, Authority/Subject Key
  Identifier, and verifying key), showing `[verified]`, `[bad signature]`, or
  `[unchecked]` and the `Signature:` result in the revocation list detail view.
- Speed up large revocation list and entry detail rendering (opening, resizing,
  fingerprint toggling, ASN.1, and PEM) by fast-pathing single-row ASCII line
  wrapping, stopping ASN.1 dumps once the 20,000-line limit is reached, and
  skipping ASN.1 inspection when opening PEM on certificates and revocation
  lists.
- Fix entry detail scrolling stopping at row 65,535 so large entries (such as
  revocation lists with tens of thousands of revoked certificates) scroll all
  the way to the end across the details, ASN.1, and PEM views.
- Import private keys encrypted in OpenSSL's legacy PEM format (`RSA PRIVATE KEY`
  and `EC PRIVATE KEY` with `Proc-Type: 4,ENCRYPTED` and `DEK-Info` headers
  using `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `DES-EDE3-CBC`, or
  `DES-CBC`).
- Export RSA and EC private keys as OpenSSL legacy PEM (`RSA PRIVATE KEY` and
  `EC PRIVATE KEY`), optionally encrypted with `AES-256-CBC` (toggled with
  `Tab` in the `Export key to:` prompt for PEM file names, with a confirmation
  warning about weaker MD5 key derivation when encrypted).
- Fix legacy OpenSSL PEM handling: offer the `Tab` toggle only for keys it
  can write, turn the toggle off when the name stops being PEM, report a
  damaged private key block as malformed, read folded PEM header lines, and
  refuse key blocks that are not padded base64.
- Prompt for a key's own password when copying entries from another keystore
  (`i`) or converting a keystore to another format (`W`) if the source
  keystore's password cannot unlock a private or JCEKS secret key, reusing
  typed passwords across remaining locked keys in the same operation and
  protecting the copied or converted keys with the destination keystore's
  password.
- Write DER-encoded PKCS #7 `SignedData` bundles (`.p7b` and `.p7c`,
  case-insensitive) when saving signed CSR replies (`S` → `r`) and when
  exporting certificates or chains (`x` / `X`), keeping the chain's order
  with the leaf first. Public keys, requests, and revocation lists are refused
  under these names, and an export with nothing to save is refused instead of
  creating an empty file.
- Batch bulk copies into PKCS12 keystores so entry relisting runs once per
  copy instead of once per entry, and use lightweight rollback checkpoints
  instead of cloning the keystore on PKCS12 key imports.

## 1.1.1

- Fix TUI and workflow correctness issues:
  - Accept unchanged CSR subjects with legacy non-2-letter `C` (country) values
    when generating a certificate signing request from an existing certificate.
  - Block secret-key entries up front when copying entries from another keystore
    into a JKS keystore so bulk copy cannot fail mid-way after partial mutation.
  - Handle Windows `AltGr` (`Ctrl+Alt`) consistently in the startup password
    prompt (not cancelling on `Ctrl+Alt+c`/`Ctrl+Alt+d`) and in the file picker
    filter.
  - Avoid double-joining relative directories in `SaveAsPrompt::suggesting`.
  - Scroll certificate, signing, and CRL form fields and the alias prompt by
    Unicode display width so wide characters and long aliases stay visible.
  - Clear stale startup warnings after creating a new keystore (`n`), clear
    stale invisible filters after deleting the last entry, guard confirmation
    (`y`), entry-detail shortcuts, and `Ctrl+U` against unexpected `Ctrl`/`Alt`
    modifiers, keep centered forms above the bottom help bar on short terminals
    (heights 16–20), and prevent duplicate certificates from 3+-cert cycles in
    CA reply chains.
  - Treat dangling symbolic links as existing in save/export pre-checks and
    default name suggestions, absolutize command-line startup paths in the
    status bar, use Modified UTF-8 with length bounds when serializing JCEKS
    secret keys, compare JKS/JCEKS integrity digests in constant time, avoid
    partial `AuthorityKeyIdentifier` state on malformed extensions, reject
    non-printable ASCII control characters in subject alternative names, and
    check `cRLSign` alongside `keyCertSign` in CA signing warnings.
  - Refresh package/CLI descriptions, fix documentation table-of-contents and
    column-reference drift in `docs/SPEC.md` and `docs/REFERENCE.md`, and update
    the crates.io publish workflow runner from `ubuntu-22.04` to
    `ubuntu-latest`.
- Fix X.509, CSR, and CRL parsing, verification, weak-algorithm detection, and
  display issues:
  - Escape control characters in rendered Subject and Issuer distinguished names
    across certificate, CSR, and CRL views, aliases, and the signing form so
    newlines and terminal escapes cannot spoof TUI fields.
  - Reject trailing bytes when parsing certificates, issuer certificates, and
    CSRs for signature verification, and report `UnsupportedOperation` from
    signature verification as unchecked rather than failed.
  - Detect weak `RSASSA-PSS` signatures using SHA-1 (including the RFC 4055
    default), `md4WithRSAEncryption`, OIW `dsaWithSHA1`, and `secp192r1` EC
    keys, and inspect the outer `signatureAlgorithm` consistently with the
    detail view.
  - Validate and respect `BIT STRING` unused bits when checking issuer
    `Key Usage` `keyCertSign` in offline chain diagnostics.
  - Require valid UTF-8 and a `-----BEGIN ` line for PEM detection so binary
    DER files containing `-----BEGIN ` bytes are not misclassified as invalid
    UTF-8 PEM.
  - Parse X.509 CRLs directly from ASN.1 so minimal v1/v2 CRLs omitting
    optional fields, negative revoked serials, and malformed extensions are
    displayed gracefully using the outer `signatureAlgorithm`.
- Harden PKCS12 reading, writing, bag ownership, and KDF handling:
  - Stage PKCS12 password changes and key imports on a clone before verifying OS
    RNG success so a mid-operation RNG failure leaves the in-memory keystore
    unchanged.
  - Prevent dual-claimed `localKeyId` / `TRUSTED_KEY_USAGE` certificate bags and
    first-match `localKeyId` hijacking, keep standalone named `Certificate`
    entries visible (and never orphan-delete them) when they appear in a private
    key's chain, and make `set_chain` and key/certificate insertions atomic on
    error.
  - Accept BER-constructed `[0]` (`0xA0`, definite or indefinite length)
    `encryptedContent` when decrypting PKCS12 safes.
  - Enforce a cumulative KDF iteration budget across the MAC and encrypted safes
    when opening a PKCS12 store, and preserve higher KDF iteration counts on
    save, password change, and new key insertion instead of downgrading to
    10,000.
- Abort RSA (and EC/Ed25519) key generation immediately on mid-generation OS RNG
  failure instead of spinning in the prime-search loop and growing candidate
  buffers unboundedly, and bound prime-candidate searches for infallible RNGs.
- Fix keystore conversion between PKCS12 and JKS/JCEKS failing when a
  certificate entry's issuer is also present in the store, by comparing only the
  entry's own certificate for certificate-only entries while still verifying
  full certificate chains on private-key entries.
- Create new, "save as", and converted keystore files with owner-only (`0600`)
  permissions on Unix, use a random suffix with collision retries for atomic
  save temporary files, and fix temporary/failed file cleanup on Windows and
  failed renames.
- Close additional secret-zeroization gaps in key import, PKCS12 writing, and
  JKS/JCEKS protection: reserve an extra byte for EOF probing and wipe buffers
  on error in bounded file reads, decode hex secret-key files without an
  unwiped intermediate buffer, wipe PKCS12 MAC password and safe-bag buffers,
  pre-allocate exact UTF-16 capacity for JKS passwords, and enable `sha1`'s
  `zeroize` feature so SHA-1 state and block buffers are wiped on drop.

- While a key pair is generated, a box now waits for it, showing the
  algorithm, an activity indicator, and the elapsed time. `Esc` cancels and
  adds nothing, `Ctrl+C` quits, and other keys are ignored. This replaces the
  read-only mode, in which an export, certificate request, or signing started
  meanwhile could act on the wrong key once the new entry was added, and a
  second generation from `S`, `g` lost the first key pair.
- Refuse to add private or secret keys to PKCS12 stores that use Java's NUL
  encoding for an empty password.
- Copying a private key that has no certificate no longer crashes the app
  (losing unsaved changes) when the open keystore is JKS or JCEKS, and no
  longer fails in a PKCS12 keystore that already holds such a key with "the
  keystore already holds this key pair". The key is copied without a chain.
- Wipe plaintext private and secret keys more thoroughly in memory: avoid an
  unwiped heap copy during JCEKS encryption, drop pending decrypted keys when
  reading a certificate file fails during key import (preventing stale key
  import state from affecting subsequent file browser flows), and wipe
  generated EC and RSA big-integer key material on drop.
- Harden untrusted-input parsing and formatting against CPU and memory
  amplification: cap Java serialization superclass chains built through
  `TC_REFERENCE` and skip collecting nested/skipped object fields, fall back to
  hexadecimal when formatting serial or CRL numbers wider than 64 bytes, reject
  malformed `Key Usage` bit strings with nonzero unused bits on empty content
  and summarize unknown bits beyond 16, and cap assembled certificate chains at
  32 certificates in PKCS12 and certificate files.
- Fix challenge-password redaction and PEM withholding in CSR/ASN.1 rendering:
  withhold PEM on CSRs that exceed the ASN.1 nesting depth or line limit,
  redact elements following a `challengePassword` OID even after a preceding
  element, withhold raw hex for malformed CSR attributes, and stop falsely
  withholding PEM on certificates or CRLs that contain the `challengePassword`
  OID.

- Refresh the README screenshots for the current app and show them in a compact
  row with links to the full-size images.

- Entry details reuse fingerprints and formatted details, ASN.1, and PEM while
  inspecting an entry, reducing repeated work on idle redraws.
- PKCS12 entry listing reuses parsed certificate metadata when building chains.
- JCEKS key protection and recovery avoid allocating a digest buffer on every
  password derivation iteration.
- Entry details wrap only the lines on screen when drawing, so scrolling large
  revocation lists, ASN.1 dumps, and PEM stays fast on every redraw.
- The file browser reads each entry's type from the directory listing instead
  of querying every file, and no longer rebuilds or lowercases entry names on
  every redraw and keystroke.

## 1.1.0

- JKS, JCEKS, and PKCS12 keystores can now be changed. Press `d` or `Delete` to delete
  the selected entry, `w` to save the changes to the opened file, and `W` to
  save the keystore to a new file. Nothing changes on disk until you save, and
  saving replaces the file in one step. The remaining entries are written
  exactly as they were read, so private and secret keys stay encrypted.
- Press `r` to rename the selected entry, and `i`
  to import a file holding one certificate as a trusted certificate. Aliases
  are stored in lower case, as Java does.
- Press `n` to create an empty JKS, JCEKS, or PKCS12 keystore, and `p` to
  change the password of the open one. In JKS and JCEKS, private-key entries
  keep their own passwords. In PKCS12, private and secret keys are re-encrypted
  with the new password, as Java expects; a key under another password stops
  the change.
- In JKS and JCEKS, press `P` to change a private key's own password. The key
  is unlocked with the keystore's password, or with its current password when
  that differs.
- Convert a keystore between JKS, JCEKS, and PKCS12: in the "save as" prompt
  (`W`), give the new name the other format's extension. Private keys are
  converted too, and the original file is left as it was.
- Export a private key with `e`, to a PKCS12 keystore or a PEM file with its
  certificates, or alone as PKCS #8 in PEM or DER. The key is encrypted with
  a password you choose; leaving it empty writes the key unencrypted, after a
  confirmation.
- Import a key pair with `i`: choose a PEM or DER private key file (PKCS #8,
  plain or encrypted, or OpenSSL's RSA and EC formats). The key must match
  its certificate, and is stored under the keystore's password.
- Copy entries from another keystore with `i`: choose a JKS, JCEKS, or PKCS12
  keystore, type its password, and pick the certificates and private keys to
  copy from the list.
- Generate a key pair with `g`: choose RSA (2048, 3072, or 4096 bits), EC
  (P-256, P-384, or P-521), or Ed25519, and fill in the subject name, the
  validity in days, alternative names, and a purpose such as TLS server or
  certificate authority. The key gets a self-signed certificate and is stored
  under the keystore's password.
- Make a certificate request with `c` on a private key. The form starts from
  the key's certificate; the request is saved to a new `.csr` file, or as
  DER under a `.der` name.
- Import a certificate authority's reply with `R` on a private key: the
  issued certificate and its issuers, from the file and from the keystore,
  replace the key's certificate chain.
- Edit a private key's certificate chain with `C`: append the issuer of its
  last certificate from a file, or remove the last certificate.
- Sign with a private key as a certificate authority: press `S`, then `r` to
  sign a certificate request from a file into a new certificate file,
  choosing the validity, the serial number, and which requested extensions
  to copy, or `g` to generate a key pair whose certificate that key signs.
  A signer whose certificate is not a CA's gives a warning.
- Secret keys in JCEKS and PKCS12 keystores: press `G` to generate an AES or
  HMAC key, or to import one from a file of hex digits or raw bytes, and `e`
  to export one, unencrypted, after a confirmation. Secret keys are now also
  converted between JCEKS and PKCS12, copied from another keystore, and, in
  JCEKS, given a password of their own with `P`.
- Sign a certificate revocation list with `S`, then `l`: type the revoked
  serial numbers, with a reason if you like, the two update times, and the
  CRL number. The list is saved to a new `.crl` file.
- Open certificate revocation lists (`.crl`, PEM or DER) to see their issuer,
  update times, extensions, and revoked certificates.
- Export a certificate's public key with `K` in the detail view, as a PEM
  `PUBLIC KEY` file or as DER under a `.der` name. The key comes from the
  certificate, so no private key is read.
- The editing shortcuts are now shown on two lines, one for the keystore and
  one for the selected entry.
- PKCS12 keystores are saved with AES-256-CBC and HMAC-SHA256, whatever they
  used before. Java 8u301, 11.0.12, and later, and OpenSSL 1.1 and later, read
  them. A passwordless Java truststore stays passwordless.
- With unsaved changes, `[modified]` is shown next to the app name, and `q`,
  `Esc`, `o`, and `n` ask before discarding them. `Ctrl+C` still quits at once.
- The keystore password now stays in memory while a keystore is open, because saving needs it. It is wiped when the keystore is closed.
- Key pairs are generated in the background, so the screen stays responsive
  during a slow RSA 4096 generation. The status bar shows the algorithm, an
  activity indicator, and the elapsed time; the keystore is read-only until
  the key pair is ready.
- File name prompts for saving, exporting, and signing now edit at a cursor:
  `Left`/`Right` and `Home`/`End` move it, typing inserts at it, `Backspace`
  and `Delete` remove the character before or under it, and long names scroll
  to keep it in view.
- Use the environment's default temporary directory for Cargo builds and tests,
  avoiding rust-analyzer temporary folders in the repository root.

## 1.0.4

- Press `a` in the detail view to show the ASN.1 structure of the selected
  certificate or certificate request, with byte offsets, named OIDs, decoded
  strings and times, and nested extension values and public keys. Press `p` to
  show its PEM encoding. A request's challenge password stays hidden in both.
- On Windows, the file browser, the path bar, and the export prompt show paths
  such as `C:\certs\server.pem` instead of the verbatim form
  `\\?\C:\certs\server.pem`.

## 1.0.3

Version 1.0.2 was tagged but never published, because its release build
failed. These are its changes.

- A certificate or certificate request file holding a single entry now opens
  straight into its details from the file browser too, as it already did from
  the command line. Files with several certificates now open on the entry list,
  from the command line as well. Keystores still open on the entry list.
- Type in the file browser to list only entries whose name starts with the
  typed text, ignoring case. `Backspace` deletes a filter character and `Esc`
  clears the filter before closing the browser. In the browser, `j`, `k`, and
  `q` are now typed into the filter (use `Up`/`Down` to move and `Ctrl+C` to
  quit), and `Backspace` no longer goes to the parent directory (use `Left`).
- The file browser selects the first directory or file when a directory opens,
  instead of the `../` entry.
- Keep PKCS12 trusted certificates visible when another certificate or key
  shares their alias, including aliases that differ only in case. Identical
  copies of a trusted certificate under the same alias are listed once.
- Reject deeply nested JCEKS superclass descriptors instead of crashing and
  leaving the terminal in raw mode.
- Show the opened file's path in the detail view, including chain diagnostics,
  as well as in the entry list. The path itself is now shown in blue.
- The password prompt shows the path of the file being opened, instead of the
  file that was already open.
- Fix PKCS12 stores without an integrity MAC sometimes accepting a wrong or
  empty password and opening as an empty, incomplete store. This always
  happened with RC4 encryption and about 1 time in 256 otherwise. Any failure
  to decrypt the contents now asks for the password again.
- Fix a crash when a PKCS12 store's legacy 3DES or RC2 encrypted contents have
  an invalid length.
- Fix reading PKCS12 contents encrypted with legacy RC4, which were shown as an
  empty, incomplete store even with the right password.
- Open PKCS12 stores without an integrity MAC whose contents Java encrypted
  with an empty password using legacy encryption. These asked for a password
  that could not be typed.
- The "No keystore selected" hint now mentions Java truststores named
  `cacerts` or `jssecacerts`, matching the file browser.
- Fix exports from a file opened through a relative path, such as
  `keystore-tui certs/server.pem`, which saved to `certs/certs/` instead of the
  suggested folder. The suggested name now shows the folder as an absolute path,
  with any `..` resolved.
- Fix the file browser failing to open when the open file was given as a bare
  name, such as `keystore-tui store.jks`.

## 1.0.1

- Adds `example.jks`, an empty-password test fixture with 20 certificate entries,
  including two expired certificates.
- Arrow keys and `j` / `k` cycle the entry-list selection, wrapping at either
  end, including arrow navigation while editing a filter.
- Show Java truststores named `cacerts` or `jssecacerts` in the file browser.
- Fix opening PKCS12 stores without an integrity MAC, including stores with
  password-encrypted certificates.

## 1.0.0

First stable release, with prebuilt binaries for Linux, macOS, and Windows.

- Opens JKS, JCEKS, and PKCS12 keystores, detecting the format from the file
  content, and verifies their integrity with the store password.
- Opens standalone PEM, DER, and PKCS#7 certificate files and PKCS#10
  certificate signing requests.
- Lists entries with their type, public key algorithm, key size, and expiry,
  highlighting certificates that expire soon or have expired and flagging weak
  keys and signature hashes.
- Filters entries by alias or subject and sorts them by alias or expiry.
- Shows full certificate details, decoded extensions, fingerprints, and the
  certificate hierarchy, checking each signature against the issuer's key.
- Diagnoses stored certificate chains offline: validity, issuer names and key
  identifiers, CA status, signing key usage, and path-length constraints.
- Exports a certificate, a whole chain, or a request to a new PEM or DER file.
- Prints its version with `--version` (`-V`) and usage with `--help` (`-h`).
- Read-only: never modifies keystores and never decrypts private keys.
