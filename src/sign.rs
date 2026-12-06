//! Signing with a private-key entry as a certificate authority: the menu
//! of what to sign, signing a certificate request from a file into a new
//! certificate file, and signing a certificate revocation list into a new
//! file.
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::{
    App, MAX_KEYSTORE_SIZE, Modal, PickerPurpose,
    certificate::{self, signature},
    certificate_file, certificate_form, certificate_request,
    crl_form::{self, CrlForm},
    export::{self, ExportPrompt, Scope},
    key_import,
    keystore::{Content, Kind},
    path_bar, read_limited, save,
    sign_form::{self, SignForm},
    signing,
};

/// A certificate request being signed with the private key at `signer` of
/// the app's entries.
pub struct Signing {
    signer: usize,
    /// The request's file name, and its DER.
    file: String,
    request: Vec<u8>,
    pub form: SignForm,
    /// What the form asked for, whether the file also holds the signer's
    /// chain, and the file name being typed, once the form is filled in.
    pub naming: Option<(signing::Terms, bool, ExportPrompt)>,
}

#[cfg(test)]
impl Signing {
    pub(crate) fn for_test(form: SignForm) -> Self {
        Self {
            signer: 0,
            file: String::new(),
            request: Vec::new(),
            form,
            naming: None,
        }
    }
}

/// A certificate revocation list being signed with the private key at
/// `signer` of the app's entries.
pub struct Revoking {
    signer: usize,
    pub form: CrlForm,
    /// What the form asked for and the file name being typed, once the form
    /// is filled in.
    pub naming: Option<(signing::Revocations, ExportPrompt)>,
}

/// The current time, in seconds since the Unix epoch.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// The single certificate request in the content `data` of the file named
/// `file`, once its own signature is verified.
fn verified_request(file: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut requests: Vec<_> = certificate_file::parse(data)
        .map(|parsed| parsed.entries)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| match entry.content {
            Content::Request(request) => Some(request),
            Content::Certificates { .. } | Content::Crl { .. } => None,
        })
        .collect();
    let request = match requests.len() {
        1 => requests.remove(0),
        0 => return Err(format!("'{file}' holds no certificate request.")),
        count => {
            return Err(format!(
                "'{file}' holds {count} certificate requests; sign a file with a single request."
            ));
        }
    };
    // Only who holds the private key can have made the request.
    match signature::verify_request(&request) {
        signature::Signature::Verified => Ok(request),
        signature::Signature::Failed(reason) => Err(format!(
            "Not signed: the request in '{file}' does not verify with its own public key: {reason}."
        )),
        signature::Signature::Unchecked(reason) => Err(format!(
            "Not signed: the signature of the request in '{file}' was not checked ({reason})."
        )),
    }
}

/// The form titled `title` for signing the request `request`, showing its
/// subject, its public key, and the extensions it asks for. `None` for a
/// request that cannot be read.
fn request_form(title: String, request: &[u8]) -> Option<SignForm> {
    let parsed = certificate_request::Request::parse(request).ok()?;
    // The certificate gets the request's key as it is.
    let public = crown::x509::csr::CertificationRequest::parse(request)
        .ok()?
        .info()
        .subject_public_key_info
        .encode();
    let public_key = certificate::public_key(&public)
        .map(|(algorithm, size)| match size {
            Some(bits) => format!("{algorithm} {bits} bits"),
            None => algorithm,
        })
        .unwrap_or_default();
    Some(SignForm::new(
        title,
        certificate::name_text(&parsed.subject),
        public_key,
        &parsed.extensions,
    ))
}

impl App {
    /// Asks what to sign with the selected private key.
    pub(crate) fn ask_sign(&mut self) {
        if !self.editable() {
            return;
        }
        let (Some(index), Some(document)) = (self.selected_entry(), &self.document) else {
            return;
        };
        let entry = &self.entries[index];
        let usable = if entry.kind() != Kind::PrivateKey.label() {
            Err("Only a private key can sign certificates.".into())
        } else {
            document
                .private_key(index)
                .map_err(|error| format!("Nothing signed: the key '{}' {error}.", entry.alias))
                .and_then(|_| {
                    let leaf = entry
                        .certificates()
                        .first()
                        .filter(|leaf| crown::x509::cert::Certificate::parse(leaf).is_ok())
                        .ok_or_else(|| {
                            "Nothing signed: the key's certificate cannot be read.".to_string()
                        })?;
                    Ok(signing::ca_warning(leaf))
                })
        };
        match usable {
            Ok(warning) => self.set_modal(Modal::SignMenu(index, warning)),
            Err(error) => self.message = Some((error, true)),
        }
    }

    /// `r` chooses a certificate request to sign, `g` fills in the form of a
    /// new key pair to sign, `l` that of a revocation list, and `Esc` signs
    /// nothing.
    pub(crate) fn handle_sign_menu(&mut self, key: KeyEvent) {
        let Some(&Modal::SignMenu(index, _)) = self.modal.as_deref() else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.modal = None,
            KeyCode::Char('r') if crate::is_text_input(key.modifiers) => {
                self.modal = None;
                self.open_picker_for(PickerPurpose::SignRequest(index));
            }
            KeyCode::Char('g') if crate::is_text_input(key.modifiers) => {
                let title = format!(
                    " Generate key pair signed by '{}' ",
                    self.entries[index].alias
                );
                self.set_modal(Modal::Generating(certificate_form::Form::signed_by(
                    title, index,
                )));
            }
            KeyCode::Char('l') if crate::is_text_input(key.modifiers) => {
                let title = format!(
                    " Revocation list signed by '{}' ",
                    self.entries[index].alias
                );
                self.set_modal(Modal::Revoking(Revoking {
                    signer: index,
                    form: CrlForm::new(title, now()),
                    naming: None,
                }));
            }
            _ => {}
        }
    }

    /// Fills in the form, then types the revocation list's file name and
    /// writes it.
    pub(crate) fn handle_revoking(&mut self, key: KeyEvent) {
        let Some(Modal::Revoking(revoking)) = self.modal.as_deref_mut() else {
            return;
        };
        let Some((_, prompt)) = &mut revoking.naming else {
            match revoking.form.handle_key(key) {
                crl_form::Outcome::Editing => {}
                crl_form::Outcome::Cancelled => self.modal = None,
                crl_form::Outcome::Submitted(list) => {
                    let directory = self
                        .keystore_path
                        .as_deref()
                        .map(path_bar::directory)
                        .unwrap_or_default();
                    let alias = &self.entries[revoking.signer].alias;
                    let prompt = ExportPrompt::new(Scope::Crl, &directory, alias);
                    revoking.naming = Some((list, prompt));
                }
            }
            return;
        };
        match prompt.handle_key(key) {
            export::Outcome::Editing => {}
            // Back to the form, as it was filled in.
            export::Outcome::Cancelled => revoking.naming = None,
            export::Outcome::Save(path) => {
                if let Some(Modal::Revoking(revoking)) = self.take_modal() {
                    match self.write_revocation_list(&revoking, &path) {
                        Ok(message) => self.message = Some((message, false)),
                        Err(error) => {
                            self.message = Some((error, true));
                            self.set_modal(Modal::Revoking(revoking));
                        }
                    }
                }
            }
        }
    }

    /// Signs the revocation list and writes it to the new file `path`: DER
    /// for a `.der` name, PEM otherwise.
    fn write_revocation_list(&self, revoking: &Revoking, path: &Path) -> Result<String, String> {
        let (Some(document), Some((list, _))) = (&self.document, &revoking.naming) else {
            return Err("No keystore is open.".into());
        };
        let entry = &self.entries[revoking.signer];
        let alias = &entry.alias;
        let key = document
            .private_key(revoking.signer)
            .map_err(|error| format!("Nothing signed: the key '{alias}' {error}."))?;
        let issuer = signing::Issuer {
            key: &key,
            certificate: entry
                .certificates()
                .first()
                .ok_or("The signing key has no certificate.")?,
        };
        save::OsRng::default().check()?;
        let mut rng = save::OsRng::default();
        let signed = signing::revocation_list(list, &issuer, &mut rng)?;
        rng.check()?;
        export::save(path, &[signed], Scope::Crl)?;
        Ok(format!(
            "Signed a revocation list of {} with '{alias}' and saved it to '{}'.",
            match list.revoked.len() {
                1 => "1 certificate".into(),
                count => format!("{count} certificates"),
            },
            path.display()
        ))
    }

    /// Opens the form for signing the request in the file at `path` with
    /// the private key at `signer`.
    pub(crate) fn sign_request_file(&mut self, signer: usize, path: &Path) {
        let file = key_import::name(path);
        let form = read_limited(path, MAX_KEYSTORE_SIZE)
            .map_err(|error| format!("Cannot read {}: {error}", path.display()))
            .and_then(|data| verified_request(&file, &data))
            .and_then(|request| {
                let title = format!(" Sign request with '{}' ", self.entries[signer].alias);
                let unreadable = format!("Not signed: the request in '{file}' cannot be read.");
                let form = request_form(title, &request).ok_or(unreadable)?;
                Ok((request, form))
            });
        match form {
            Ok((request, form)) => {
                self.set_modal(Modal::Signing(Signing {
                    signer,
                    file,
                    request,
                    form,
                    naming: None,
                }));
            }
            Err(error) => self.message = Some((error, true)),
        }
    }

    /// Fills in the form, then types the certificate's file name and writes
    /// it.
    pub(crate) fn handle_signing(&mut self, key: KeyEvent) {
        let Some(Modal::Signing(signing)) = self.modal.as_deref_mut() else {
            return;
        };
        let Some((_, _, prompt)) = &mut signing.naming else {
            match signing.form.handle_key(key) {
                sign_form::Outcome::Editing => {}
                sign_form::Outcome::Cancelled => self.modal = None,
                sign_form::Outcome::Submitted(terms, with_chain) => {
                    let directory = self
                        .keystore_path
                        .as_deref()
                        .map(path_bar::directory)
                        .unwrap_or_default();
                    // Named after the request's file, without its extension.
                    let stem = Path::new(&signing.file)
                        .file_stem()
                        .map(|stem| stem.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let prompt = ExportPrompt::new(Scope::Certificate, &directory, &stem);
                    signing.naming = Some((terms, with_chain, prompt));
                }
            }
            return;
        };
        match prompt.handle_key(key) {
            export::Outcome::Editing => {}
            // Back to the form, as it was filled in.
            export::Outcome::Cancelled => signing.naming = None,
            export::Outcome::Save(path) => {
                if let Some(Modal::Signing(signing)) = self.take_modal() {
                    match self.write_signed(&signing, &path) {
                        Ok(message) => self.message = Some((message, false)),
                        Err(error) => {
                            self.message = Some((error, true));
                            self.set_modal(Modal::Signing(signing));
                        }
                    }
                }
            }
        }
    }

    /// Signs the request and writes its certificate to the new file `path`,
    /// followed by the signer's chain when that was asked for.
    fn write_signed(&self, signing: &Signing, path: &Path) -> Result<String, String> {
        let (Some(document), Some((terms, with_chain, _))) = (&self.document, &signing.naming)
        else {
            return Err("No keystore is open.".into());
        };
        let entry = &self.entries[signing.signer];
        let alias = &entry.alias;
        let key = document
            .private_key(signing.signer)
            .map_err(|error| format!("Nothing signed: the key '{alias}' {error}."))?;
        let issuer = signing::Issuer {
            key: &key,
            certificate: entry
                .certificates()
                .first()
                .ok_or("The signing key has no certificate.")?,
        };
        save::OsRng::default().check()?;
        let mut rng = save::OsRng::default();
        let certificate = signing::request_certificate(
            &signing.request,
            terms.clone(),
            &issuer,
            now(),
            &mut rng,
        )?;
        rng.check()?;
        let mut items =
            Vec::with_capacity(1 + usize::from(*with_chain) * entry.certificates().len());
        items.push(certificate.as_slice());
        if *with_chain {
            items.extend(entry.certificates().iter().map(Vec::as_slice));
        }
        export::save(path, &items, Scope::Certificate)?;
        Ok(format!(
            "Signed the request in '{}' with '{alias}' and saved the certificate to '{}'.",
            signing.file,
            path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{KEYTOOL_REQUEST, ed25519_certificate, ed25519_request};

    #[test]
    fn a_form_needs_a_request_that_can_be_read() {
        assert!(request_form(" Sign ".into(), &ed25519_request("device", &[])).is_some());
        assert!(request_form(" Sign ".into(), KEYTOOL_REQUEST).is_none());
        let fixture = crown::asn1::pem::parse(std::str::from_utf8(KEYTOOL_REQUEST).unwrap());
        assert!(request_form(" Sign ".into(), &fixture.unwrap()[0].data).is_some());
        assert!(request_form(" Sign ".into(), b"junk").is_none());
    }

    #[test]
    fn only_a_single_verified_request_is_signed() {
        let request = ed25519_request("device", &[]);
        let pem = |der: &[u8]| crown::asn1::pem::encode("CERTIFICATE REQUEST", der);
        assert_eq!(
            verified_request("a.csr", pem(&request).as_bytes()),
            Ok(request.clone())
        );
        assert!(verified_request("a.csr", KEYTOOL_REQUEST).is_ok());

        let none = ed25519_certificate("leaf", "leaf", 3, 3);
        for data in [&none[..], b"junk"] {
            assert_eq!(
                verified_request("a.csr", data),
                Err("'a.csr' holds no certificate request.".into())
            );
        }
        let two = [pem(&request), pem(&request)].concat();
        assert!(
            verified_request("a.csr", two.as_bytes())
                .unwrap_err()
                .contains("holds 2 certificate requests")
        );

        // A request changed after it was signed, and one whose signature
        // algorithm is not known.
        let mut altered = request.clone();
        let at = altered.windows(6).position(|w| w == b"device").unwrap();
        altered[at] = b'D';
        assert!(
            verified_request("a.csr", &altered)
                .unwrap_err()
                .contains("does not verify with its own public key: the signature does not match.")
        );
        let mut unknown = request;
        let last = unknown
            .windows(3)
            .rposition(|w| w == [0x2b, 0x65, 0x70])
            .unwrap();
        unknown[last + 2] = 0x7f;
        assert!(
            verified_request("a.csr", &unknown)
                .unwrap_err()
                .contains("was not checked (")
        );
    }
}
