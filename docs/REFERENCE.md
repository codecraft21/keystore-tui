# Usage reference

[Back to the README](../README.md) for an overview and installation instructions.

## Contents

- [Opening a file from the command line](#opening-a-file-from-the-command-line)
- [Opening a file with the browser](#opening-a-file-with-the-browser)
- [Entry list](#entry-list)
- [Editing and saving](#editing-and-saving)
- [Entry details](#entry-details)
- [Offline chain diagnostics](#offline-chain-diagnostics)
- [ASN.1 and PEM views](#asn1-and-pem-views)
- [Revocation lists](#revocation-lists)
- [Certificate requests](#certificate-requests)
- [Exporting certificates](#exporting-certificates)
- [Quitting](#quitting)

## Opening a file from the command line

Pass a keystore or certificate file path when starting the app:

```sh
keystore-tui "path/to/store.jks"
keystore-tui "path/to/certificate.pem"
# From the repository:
cargo run --locked -- "path/to/store.jks"
```

The path can be relative or absolute; quote it if it contains spaces. JKS,
JCEKS, and PKCS12 keystores are supported. Empty-password stores and unencrypted
PKCS12 stores without an integrity MAC open immediately. PKCS12 stores with
no MAC can still require a password to decrypt their contents; no integrity
verification is available for these stores. Otherwise, enter the password at
the hidden terminal prompt.
There is one attempt: an incorrect password exits with code 1. `Esc`, `Ctrl+C`,
or `Ctrl+D` cancels and exits non-zero.

Standalone certificates (PEM, DER, or PKCS#7), certificate requests, and
certificate revocation lists open
without a password. A file holding a single certificate, request, or revocation
list opens
directly in the detail screen, both from the command line and from the file
browser; press `Esc` to return to the entry list. Files with several entries
open on the entry list. Keystores always open on the entry list, even with a
single entry.

If the path is missing, unreadable, or not a supported file, the app opens
normally with a yellow message at the bottom. Use the file browser to open
another file, including a standalone certificate or certificate request.
Without a path, the app starts with no file selected. Extra arguments print
usage and exit with code 2. `keystore-tui --version` (`-V`) prints the version
and `keystore-tui --help` (`-h`) prints usage; both exit without starting the
app.

## Opening a file with the browser

Press `o` (or `Ctrl+O`) to open the file browser. It starts in the working
directory, or in the current file's directory when you open another file. It
shows directories first, then keystores (`.jks`, `.jceks`, `.p12`, `.pfx`),
certificate files (`.pem`, `.crt`, `.cer`, `.der`, `.p7b`, `.p7c`),
certificate requests (`.csr`, `.p10`), certificate revocation lists (`.crl`),
and private key files (`.key`, `.p8`, for importing key pairs). Java truststores named `cacerts` or
`jssecacerts` also appear without a file extension. The first directory or
file is selected when a directory opens.

Type the start of a name to list only the entries that begin with it, ignoring
case. `../` is hidden while you filter, and each directory you enter starts
without a filter. Every letter, including `j`, `k`, and `q`, is typed into the
filter.

| Key | Action in the file browser |
| --- | --- |
| Characters | Add to the name filter |
| `Backspace` | Delete the last filter character |
| `Up` / `Down` | Move the selection, wrapping at either end (including `../`) |
| `Home` / `End` | Jump to the first / last entry |
| `Enter` | Enter a directory or select a file |
| `Right` | Enter the selected directory |
| `Left` or `Enter` on `../` | Go to the parent directory |
| `Esc` | Clear the filter; with no filter, cancel and keep the previous selection |

After you select a file, type the keystore password and press `Enter`. Input is
masked, `Backspace` deletes a character, and `Esc` cancels. A keystore with an
empty password opens without asking. If the file is invalid, unreadable, or the
password is wrong, an error appears in red. Cancelling the browser or the
password prompt keeps the keystore that was already open. The path of the file
being opened is shown below the prompt, and the path of the open file stays
visible below the entry list and the detail view.

A certificate file opens without a password. Each certificate in it, in PEM,
DER, or PKCS#7 form, is listed as a `Certificate` entry in file order, named by
its subject common name. Its hierarchy is built from the other certificates in
the same file. Certificate signing requests (PKCS#10) and certificate
revocation lists, in PEM or DER, open the same way and are listed as
`Certificate request` (named by subject) and `Revocation list` (named by
issuer) entries. Private keys and other PEM blocks are not read; a yellow
warning says when some were present.

## Entry list

The main view lists the keystore's entries, sorted by alias. The status bar
shows the path of the open keystore, and the table's bottom border shows the
entry count, any filter, and the sort order.

Entries sharing an alias remain separate rows, including PKCS12 trusted
certificates whose names match another certificate or key.

| Column | Shows |
| --- | --- |
| Alias | The entry alias |
| Type | Private key, Trusted certificate, Secret key, Certificate, Certificate request, or Revocation list |
| Algorithm | The certificate's or request's public key algorithm (RSA, EC, DSA, Ed25519, ...), or `-` when none is present |
| Key size | The key size in bits (RSA/DSA modulus, EC curve size), or `-` when none is present |
| Expires | The certificate's expiry date (UTC): yellow within 30 days of expiry, red once it has passed; `-` for a request, revocation list, secret key, or private key without a certificate |
| Crypto | `Weak`, in yellow, when the certificate's or request's key is too short or a certificate's signature uses a broken hash; `-` when no certificate or request is present |

| Key | Action in the entry list |
| --- | --- |
| `Up` / `Down` or `k` / `j` | Move the selection, wrapping at either end |
| `Enter` | Inspect the selected entry |
| `/` | Type a filter, or edit the applied one |
| `s` | Switch the sort order between alias and expiry date |
| `o` | Open another keystore or certificate file |
| `n` | Create a new, empty JKS, JCEKS, or PKCS12 keystore |
| `g` | Generate a key pair with a self-signed certificate |
| `G` | Generate a secret key, or import one from a file (JCEKS and PKCS12) |
| `i` | Import a trusted certificate, a key pair, or another keystore's entries from a file |
| `e` | Export the selected private key, alone or with its certificates, or the selected secret key |
| `c` | Make a certificate request (CSR) for the selected private key |
| `R` | Import a CA reply: replace the selected private key's certificate chain with the issued one |
| `C` | Edit the selected private key's certificate chain: append an issuer from a file, or remove the last certificate |
| `S` | Sign with the selected private key: a certificate request from a file, a new key pair, or a revocation list |
| `r` | Rename the selected entry |
| `d` / `Delete` | Delete the selected entry |
| `w` | Save the changes to the opened file |
| `W` | Save the keystore to a new file, converting it when the name asks for another format |
| `p` | Change the keystore password |
| `P` | Change the selected private key's or JCEKS secret key's own password (JKS and JCEKS) |

Press `/` to filter by part of the alias or the certificate subject (such as
`CN=example`), ignoring case. The list updates as you type, and every letter,
including `q` and `s`, goes into the filter. `Up` / `Down` move the selection,
`Backspace` deletes a character, `Enter` keeps the filter, and `Esc` clears it.
To clear an applied filter, press `/` and then `Esc`.

Press `s` to sort by expiry date, soonest first, and again to return to alias
order.

## Editing and saving

JKS, JCEKS, and PKCS12 keystores can be changed; certificate files cannot,
and neither can a PKCS12 keystore whose entry list is incomplete. Every change appears in the list at once and puts `[modified]`
next to the app name, but nothing changes on disk until you save.

Before adding a private or secret key to a PKCS12 keystore opened with an
empty password, press `p` to set a password.

- **Delete:** press `d` or `Delete` on an entry, then `y` to confirm; any other
  key cancels. In PKCS12, a private key goes with its certificate and the
  chain certificates no other entry uses.
- **Rename:** press `r` on an entry, edit its alias, and press `Enter`.
- **Generate a key pair:** press `g` and fill in the form. Choose the
  algorithm (RSA 2048, 3072, or 4096, EC P-256, P-384, or P-521, or Ed25519)
  and the purpose with `Left` / `Right`, and type the other fields (`Ctrl+U`
  clears a text field); move between them with `Up` / `Down` or
  `Tab` / `Shift+Tab`. Only the common name is
  required. Alternative names are separated by commas: DNS names, IP
  addresses, or email addresses. The purpose sets the key usage extensions
  for a TLS server, a TLS client, both, a certificate authority, or code
  signing. Press `Enter`, then confirm or edit the alias; `Esc` there goes
  back to the form. The new key gets a self-signed certificate and is stored
  under the keystore's password.
  The key is made while a box shows the algorithm, an activity indicator,
  and the elapsed time. Press `Esc` to cancel, which adds nothing, or
  `Ctrl+C` to quit; other keys are ignored until the key pair is ready.
- **Make a certificate request:** press `c` on a private key. The form
  starts from the key's certificate; change the subject or the alternative
  names if the request should differ, and choose a purpose to ask for key
  usage extensions. Press `Enter`, edit the file name (`Esc` returns to the
  form), and press `Enter` again: a `.der` name saves DER, any other name PEM.
  Send the file to your certificate authority. The keystore is not changed.
- **Import a CA reply:** press `R` on the private key the certificate was
  issued for and choose the file the certificate authority sent (PEM, DER,
  or PKCS#7). The certificate must hold the key's public key. Its chain is
  completed from the file's other certificates and, where they end, from
  certificates already in the keystore, so import the authority's
  certificates first (`i`) if the reply holds only your own.
- **Edit a certificate chain:** press `C` on a private key, then `a` to
  append the issuer of the chain's last certificate from a file holding that
  one certificate, or `x` to remove the last certificate. The key's own
  certificate always stays. Use it to complete or shorten a chain that the
  details' chain diagnostics complain about. In PKCS12, a certificate the
  keystore also holds as a trusted certificate cannot be removed from a
  chain.
- **Import a trusted certificate:** press `i`, choose a file holding one
  certificate (PEM, DER, or PKCS#7) in the browser, then confirm or edit the
  suggested alias and press `Enter`.
- **Import a key pair:** press `i` and choose the file holding the private
  key: a PEM file (PKCS #8, plain or encrypted, or OpenSSL's `RSA PRIVATE KEY`
  and `EC PRIVATE KEY`, plain or encrypted with `AES-128-CBC`, `AES-192-CBC`,
  `AES-256-CBC`, `DES-EDE3-CBC`, or `DES-CBC`) or a DER PKCS #8 file. Type the
  file's password if it is encrypted. If the file has no certificate, choose
  the certificate file next. Then confirm or edit the alias. The key must match
  one of the certificates; it is stored under the keystore's password.
- **Sign a certificate request:** press `S` on the private key of your
  certificate authority, then `r`, and choose the `.csr` file. Its signature
  is checked first. In the form, set the validity in days, a serial number in
  hex if you want a particular one, and whether the file also gets the
  signer's chain (`Ctrl+U` clears a text field). Each extension the request
  asks for is listed: `Space` (or `Left` / `Right`) marks the ones the
  certificate gets. A request for a certificate authority starts unmarked. Then
  edit the file name (`Esc` returns to the form) and press `Enter`. The
  certificate is written to a new PEM file, as DER-encoded PKCS#7 under a
  `.p7b` or `.p7c` name (with or without the signer's chain), or as DER under a
  `.der` name when saving the certificate only; the keystore is not changed.
  Check the result with `openssl verify -CAfile ca.pem issued.pem` or
  `openssl pkcs7 -inform DER -in issued.p7b -print_certs -noout`.
- **Generate a key pair signed by another key:** press `S` on the signing
  private key, then `g`, and fill in the form as for `g`. The new entry's
  chain is its certificate followed by the signer's chain.
- **Sign a revocation list:** press `S` on the private key of your
  certificate authority, then `l`. Type the revoked serial numbers in hex,
  separated by commas; a reason may follow each one, as in
  `01A4=keyCompromise, 0F`. Adjust the two update times and the CRL number
  (`Ctrl+U` clears a text field), then edit the file name (`Esc` returns to
  the form) and press `Enter`. The list is written to a new
  `.crl` file as PEM, or as DER under a `.der` name; the keystore is not
  changed. Check the result with
  `openssl crl -in ca.crl -text -noout -CAfile ca.pem`.
- When the signer's certificate is not a certificate authority's, a yellow
  warning says so, and signing still works: other software may reject what
  it signs.
- **Copy entries from another keystore:** press `i`, choose a JKS, JCEKS, or
  PKCS12 keystore, and type its password. In the list, press `Space` to choose
  entries or `a` for all, then `Enter` (pressing `Enter` with nothing marked
  imports the highlighted entry, and a single-entry keystore skips the list).
  Several entries keep their aliases,
  and those whose alias already exists are skipped; a single entry lets you
  edit its alias. Private and secret keys are stored under the open keystore's
  password. Secret keys are copied into JCEKS and PKCS12 keystores. When a key
  has a password other than the source keystore's, keystore-tui prompts for it
  (reusing typed passwords across remaining locked keys in the same copy). A
  private key without a certificate is copied without one into any format.
- **Generate a secret key:** in a JCEKS or PKCS12 keystore, press `G`, choose
  the algorithm with `Left` / `Right` (AES with 128, 192, or 256 bits, or
  HMAC with SHA-1, SHA-256, SHA-384, or SHA-512), press `Enter`, and confirm
  or edit the alias.
- **Import a secret key:** press `G`, then `i`, and choose the file (the
  browser lists all files regardless of extension). It holds
  the key as hex digits or as its bytes, 1 to 1024 of them. Choose the
  algorithm, then the alias.
- **Export a secret key:** press `e` on it, edit the file name, and confirm
  with `y`: the key is written unencrypted. A `.hex` or `.txt` name writes
  hex digits; any other name writes the key's bytes.
- **Export a private key:** press `e` on a private key, edit the file name,
  and type a password twice. A `.p12` or `.pfx` name writes a PKCS12 keystore
  with the key and its certificates, a `.pem` name the key followed by its
  certificates, a `.key` name the key alone as PEM, and a `.p8` or `.der`
  name the key alone as DER. For an RSA or EC key with a PEM name, press `Tab`
  to toggle OpenSSL's legacy `RSA PRIVATE KEY` / `EC PRIVATE KEY` format
  (encrypted with `AES-256-CBC` and MD5 key derivation, with a confirmation
  warning). The key is encrypted with the password. With an empty password (not
  for PKCS12) the key is written unencrypted, after you confirm with `y`.
  Existing files are never replaced.
- **Change the password:** press `p`, then type the new password twice. In JKS
  and JCEKS only the keystore's own password changes; private-key and
  secret-key entries keep the passwords they were protected with, as with
  `keytool -storepasswd`. In PKCS12, the private and secret keys are re-encrypted
  with the new password too, as Java expects; if a key is protected by another
  password, nothing is changed.
- **Change a key password:** in JKS and JCEKS, press `P` on a private key, or
  on a JCEKS secret key. If
  the key has a password other than the keystore's, type it first; then type
  the new password twice. JCEKS key passwords must be printable ASCII. PKCS12
  keys always share the keystore's password.

To create a keystore, press `n`, edit the suggested file name, and type its
password twice. A `.jceks` name creates a JCEKS keystore, a `.p12` or `.pfx`
name a PKCS12 keystore, which needs a password, and any other name a JKS
keystore. The empty keystore is written at once and opened, ready for
importing certificates.

In an alias prompt every key, including `q`, is typed into the alias;
`Backspace` deletes a character, `Ctrl+U` clears it, and `Esc` cancels. Aliases
are stored in lower case, as Java does, and an alias another entry already has
is refused.

Press `w` to save the changes to the opened file. The file is replaced in one
step, so it holds either the old or the new content, never a partial one. The
other entries are written exactly as they were read: private and secret keys
stay encrypted, and the keystore keeps its format and password. A PKCS12
keystore is saved with AES-256 and HMAC-SHA256, whatever it used before, which
Java 8u301, 11.0.12, and later, and OpenSSL 1.1 and later, read; one without a
password stays without one.

Press `W` to save the keystore under a new name, then edit the suggested name
and press `Enter`. The prompt works like the [export
prompt](#exporting-certificates): existing files are never replaced, and `Esc`
cancels. The new file becomes the opened one.

To convert a keystore to another format, give the new name that format's
extension: `.jks`, `.jceks`, or `.p12` (or `.pfx`). The converted keystore has
the same password, for the keystore and for every key in it, and the original
file is left as it was. When a key has a password other than the keystore's,
keystore-tui prompts for it (reusing typed passwords across remaining locked
keys). Secret keys are converted between JCEKS and PKCS12; a keystore holding
one cannot become a JKS keystore.

With unsaved changes, `q`, `Esc`, `o`, and `n` ask before discarding them; press `y`
to go on. `Ctrl+C` quits at once and discards them.

The keystore password stays in memory while the keystore is open, because
saving needs it, and is wiped when the keystore is closed.

## Entry details

Pressing `Enter` on an entry opens a full-screen, read-only view. The top pane
shows the certificate hierarchy, with the entry's own certificate selected. The
bottom pane shows the selected certificate's fields: version, subject, issuer,
serial number, validity, public key, signature algorithm, SHA-256 or SHA-1
fingerprint, and extensions. Common extensions such as Subject Alternative Name,
Key Usage, Extended Key Usage, and Basic Constraints are decoded; others are
shown as their OID and value in hex.

Weak keys and signatures are explained in yellow below the signature algorithm,
and weak certificates are marked `[weak]` in the hierarchy. A self-signed
certificate's own signature is not flagged, because a root is trusted for where
it is stored rather than for its signature.

Each certificate's signature is checked offline with the public key of the
certificate above it in the hierarchy, or with its own key for a self-signed
root. The hierarchy marks each certificate `[verified]` in green, `[bad
signature]` in red, or `[unchecked]` when the issuer is not stored or the
algorithm is not supported, such as brainpool or secp256k1 keys. The details
explain the result below the signature algorithm.

| Key | Action in the detail view |
| --- | --- |
| `Tab` / `Shift+Tab` | Switch focus between hierarchy and details |
| `Up` / `Down` or `k` / `j` | Select a certificate or scroll the focused details |
| `PageUp` / `PageDown`, `Home` / `End` | Scroll details by a page or to the start / end |
| `d` | Toggle whole-chain diagnostics / certificate details |
| `l` / `L` | In chain diagnostics: choose a local CRL file to check / clear the loaded CRL |
| `a` | Toggle the selected certificate's ASN.1 structure / details |
| `p` | Toggle the selected certificate's PEM encoding / details |
| `f` | Toggle SHA-256 / SHA-1 fingerprints; kept while switching certificates |
| `x` | Export the selected certificate, certificate request, or revocation list |
| `X` | Export the entry's whole chain, leaf first |
| `K` | Export the selected certificate's public key |
| `Esc` | Return to the entry list, preserving its selection and scroll position |
| `q` / `Ctrl+C` | Quit |

The hierarchy only shows certificates stored in the keystore. It does not fetch
missing issuers or check whether a certificate is trusted: a verified signature
only means the stored issuer's key made it, not that the chain is valid.

## Offline chain diagnostics

Press `d` in a certificate detail view to show the whole stored chain, leaf
first, in the bottom pane. Press `d` again to return to the selected certificate.
The pane takes keyboard focus; use arrows, `PageUp` / `PageDown`, or `Home` /
`End` to scroll. `Esc` returns to the entry list, as usual.

Each certificate has separate green `PASS`, red `PROBLEM`, and yellow `UNKNOWN`
results for its validity period, signature, and revocation status (`NOT REVOKED`,
`REVOKED`, or `UNKNOWN`). Adjacent certificates are checked for issuer-name and
AKI/SKI agreement. Certificates acting as issuers are checked for CA Basic
Constraints, certificate-signing Key Usage when present, and path length limits
(excluding the target and self-issued intermediates). Missing, malformed,
duplicate, or unsupported data is reported explicitly. Existing chain
construction warnings are included.

These are diagnostics of the stored path, not full certificate validation.
Trust remains unchecked, and revocation is unchecked (each certificate shows
`UNKNOWN`) unless you choose a local CRL file with `l` (press `L` to clear it).
Choosing a CRL checks it offline: its signature must verify with a matching
issuer certificate in the stored chain before any serial numbers are checked.
When verified, the report shows CRL freshness (including when the list is past
its Next Update), issuer `cRLSign` Key Usage, AKI/SKI agreement, and any CRL
scope or critical-extension caveats (such as Delta CRLs or Issuing Distribution
Point restrictions), along with an early summary if any certificate is revoked.
Each certificate then shows `REVOKED` (with revocation time and reason),
`NOT REVOKED`, or `UNKNOWN`. A listed serial on a verified, in-scope CRL still
shows `REVOKED` even when freshness caveats apply (such as an out-of-date CRL);
freshness, `cRLSign`, AKI/SKI, or scope caveats prevent a definitive
`NOT REVOKED` for unlisted certificates, which report `UNKNOWN` instead (as do
the CRL issuer itself, certificates issued by a different issuer, certificates
outside the CRL's scope, or any certificate when the list's signature cannot be
verified). No issuers or CRLs are downloaded
and no system trust store is used. Name constraints, certificate policies,
intended purpose, hostnames, and authority issuer/serial matching are not
evaluated by this view. A passing check does not establish that a certificate is
trusted or usable.

## ASN.1 and PEM views

Press `a` in the detail view to show the DER structure of the selected
certificate, certificate request, or revocation list in the bottom pane. Press `p` to show
it in PEM instead. Press the same key again to return to the details. The pane
takes keyboard focus; press `Tab` to focus the hierarchy and select another
certificate.

Each line of the ASN.1 view starts with the element's byte offset and is
indented by depth. OIDs are named when known, strings and times are decoded,
and wrapped DER inside OCTET and BIT STRINGs, such as extension values and
public keys, is listed as nested elements. Other values are shown in hex, and
bytes that cannot be decoded are reported with the reason.

A certificate request's challenge password is never shown, not even in these
views. When a request holds one, or has bytes that cannot be decoded, the ASN.1
view leaves them out with a note, and the PEM view is not shown; press `x` to
export the request instead.

## Revocation lists

A certificate revocation list (`.crl`, PEM or DER) opens in the same view. The
details show its issuer, its two update times, its extensions, such as the
CRL number, and each revoked certificate's serial number, revocation time, and
reason. When the issuer's certificate is in the same file, the list's signature
is checked offline with its public key (`[verified]` in green, `[bad signature]`
in red, or `[unchecked]`); otherwise the signature is not checked, and neither
is whether the list is current or its issuer trusted. `x` exports the list, and
`a` and `p` show its [ASN.1 structure and PEM encoding](#asn1-and-pem-views).

## Certificate requests

A certificate request opens in the same view. The top pane shows the request
instead of a hierarchy, and the details show its version, subject, public key,
signature algorithm, fingerprint, requested extensions (decoded like a
certificate's), and any other attributes. A challenge password is reported as
present but never shown. The signature is checked with the request's own public
key: `[verified]` means the request is intact and was signed with the matching
private key. Short keys are flagged as weak; the request's signature hash is not,
because it does not carry into the issued certificate. The details pane has
focus, so `Up` / `Down` scroll it, and `x` exports the request. `a` and `p`
show the request's [ASN.1 structure and PEM encoding](#asn1-and-pem-views).

## Exporting certificates

Press `x`, `X`, or `K` in the detail view, then edit the suggested file name and press
`Enter`. The suggestion is `<alias>.pem` (or `<alias>-chain.pem`) next to the
open file, `<alias>-public-key.pem` for a public key, `<alias>.csr` for a
certificate request, or `<alias>.crl` for a revocation list. A name ending in
`.p7b` or `.p7c` saves a certificate or chain as a DER-encoded PKCS#7 bundle,
leaf first (other exports are refused under these names); a
name ending in `.der` saves a single certificate, public key, request, or
revocation list as DER; any other name saves PEM. Relative names are saved next
to the open file. Every key,
including `q`, is typed into the name at the cursor; `Left`/`Right` and
`Home`/`End` move the cursor, `Backspace` deletes the character before it,
`Delete` the character under it, `Ctrl+U` clears the name, and `Esc` cancels.
Every file name prompt (save as, new keystore, exports, and signed files)
edits this way, and a long name scrolls to keep the cursor in view. Existing files are never replaced:
the save fails with a red message and you can choose another name.

`K` saves the public key of the selected certificate as a SubjectPublicKeyInfo
(a PEM `PUBLIC KEY` block, or DER), exactly as the certificate holds it. It
works for trusted certificates and private-key entries alike, and never reads
the private key. Check the file with `openssl pkey -pubin -in <file> -text -noout`.

## Quitting

| Key | Quits from |
| --- | --- |
| `q` | The entry list or detail view, when no prompt, form, menu, or overlay is open; asks first with unsaved changes |
| `Esc` | The entry list, when no prompt, form, menu, or overlay is open; asks first with unsaved changes |
| `Ctrl+C` | Any view, including the file browser, the password prompt, while typing a filter or file name, and while a key pair is generated; discards unsaved changes without asking |

The terminal is restored when the app exits.
