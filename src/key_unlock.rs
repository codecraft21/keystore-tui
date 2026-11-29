//! Prompting for separate key passwords when copying entries from another
//! keystore or converting a keystore to another format.
use std::{collections::VecDeque, path::PathBuf};

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use zeroize::Zeroizing;

use crate::{
    App, Modal, Password, copy_entries, is_text_input,
    keystore::{KeystoreEntry, Kind},
    save::{self, Document, KeyAccessError},
    secret_key,
};

/// Which operation is waiting for separate key passwords.
enum UnlockPurpose {
    /// Converting the open keystore into a new file of `target` format.
    Convert {
        save_as: save::SaveAsPrompt,
        path: PathBuf,
        target: save::Format,
    },
    /// Copying `picked` entries from another keystore (`selection`).
    Copy {
        selection: Box<copy_entries::Selection>,
        picked: Vec<usize>,
    },
}

/// Prompts for one or more keys whose own password differs from the source
/// keystore's password. Passwords typed in this operation are tried
/// automatically on remaining locked keys, and all buffers are wiped on drop.
pub(crate) struct KeyUnlock {
    purpose: UnlockPurpose,
    /// Entry indices still waiting to be unlocked; the front is prompted next.
    pending: VecDeque<usize>,
    /// Passwords entered so far in this operation, tried on later keys.
    tried: Vec<Password>,
    /// Unlocked entry indices paired with the password that opened each one.
    unlocked: Vec<(usize, Password)>,
    /// The password currently being typed.
    pub(crate) current: Password,
}

impl KeyUnlock {
    pub(crate) fn for_convert(
        save_as: save::SaveAsPrompt,
        path: PathBuf,
        target: save::Format,
        pending: Vec<usize>,
    ) -> Self {
        Self {
            purpose: UnlockPurpose::Convert {
                save_as,
                path,
                target,
            },
            pending: pending.into(),
            tried: Vec::new(),
            unlocked: Vec::new(),
            current: Password::default(),
        }
    }

    pub(crate) fn for_copy(
        selection: copy_entries::Selection,
        picked: Vec<usize>,
        pending: Vec<usize>,
    ) -> Self {
        Self {
            purpose: UnlockPurpose::Copy {
                selection: Box::new(selection),
                picked,
            },
            pending: pending.into(),
            tried: Vec::new(),
            unlocked: Vec::new(),
            current: Password::default(),
        }
    }

    /// The alias of the key whose password is being asked for.
    pub(crate) fn current_alias<'a>(&'a self, entries: &'a [KeystoreEntry]) -> &'a str {
        let index = *self.pending.front().expect("pending keys are non-empty");
        match &self.purpose {
            UnlockPurpose::Convert { .. } => &entries[index].alias,
            UnlockPurpose::Copy { selection, .. } => &selection.entries()[index].alias,
        }
    }
}

enum VerifyError {
    Password,
    Failed(String),
}

/// Checks whether `password` unlocks the private or secret key at `index`,
/// and that the unlocked key is usable for the operation. The decrypted key
/// is wiped as soon as it is checked.
fn verify_key(
    document: &Document,
    entry: &KeystoreEntry,
    index: usize,
    password: &str,
    convert_target: Option<save::Format>,
) -> Result<(), VerifyError> {
    if entry.kind() == Kind::SecretKey.label() {
        match document.secret_key_with(index, Some(password)) {
            Ok(secret) => {
                if convert_target == Some(save::Format::Pkcs12)
                    && secret_key::to_pkcs8(&secret).is_none()
                {
                    return Err(VerifyError::Failed(format!(
                        "Not converted: PKCS12 has no name for the algorithm '{}' of the secret key '{}'.",
                        secret.algorithm, entry.alias
                    )));
                }
                Ok(())
            }
            Err(KeyAccessError::Password) => Err(VerifyError::Password),
            Err(KeyAccessError::Other(error)) => {
                Err(VerifyError::Failed(if convert_target.is_some() {
                    format!("Not converted: the secret key '{}' {error}.", entry.alias)
                } else {
                    format!("'{}' is not copied: {error}.", entry.alias)
                }))
            }
        }
    } else {
        match document.private_key_with(index, Some(password)) {
            Ok(_) => Ok(()),
            Err(KeyAccessError::Password) => Err(VerifyError::Password),
            Err(KeyAccessError::Other(error)) => {
                Err(VerifyError::Failed(if convert_target.is_some() {
                    format!("Not converted: the key '{}' {error}.", entry.alias)
                } else {
                    format!("'{}' is not copied: {error}.", entry.alias)
                }))
            }
        }
    }
}

fn clone_password(password: &Password) -> Password {
    Password(Zeroizing::new(password.0.as_str().to_owned()))
}

impl App {
    pub(crate) fn handle_key_unlock(&mut self, key: KeyEvent) {
        match key.code {
            // Cancel atomically: drop all collected passwords and return to
            // the previous prompt (the entry list or "save as").
            KeyCode::Esc => {
                if let Some(Modal::KeyUnlock(unlock)) = self.take_modal() {
                    self.abandon_unlock(unlock);
                }
            }
            KeyCode::Enter => {
                if let Some(Modal::KeyUnlock(unlock)) = self.take_modal() {
                    self.submit_key_unlock(unlock);
                }
            }
            KeyCode::Backspace => {
                if let Some(Modal::KeyUnlock(unlock)) = self.modal.as_deref_mut() {
                    unlock.current.pop();
                }
            }
            KeyCode::Char(character) if is_text_input(key.modifiers) => {
                if let Some(Modal::KeyUnlock(unlock)) = self.modal.as_deref_mut() {
                    unlock.current.push(character);
                }
            }
            _ => {}
        }
    }

    fn submit_key_unlock(&mut self, mut unlock: KeyUnlock) {
        let candidate = std::mem::take(&mut unlock.current);
        let Some(&index) = unlock.pending.front() else {
            return;
        };
        let verified = self.check_unlock(&unlock, index, &candidate.0);
        match verified {
            Err(VerifyError::Password) => {
                self.message = Some(("Incorrect password.".into(), true));
                self.set_modal(Modal::KeyUnlock(unlock));
                return;
            }
            Err(VerifyError::Failed(message)) => {
                self.unusable_key(unlock, index, candidate, message);
                return;
            }
            Ok(()) => {
                unlock.pending.pop_front();
                unlock.unlocked.push((index, clone_password(&candidate)));
                if !unlock
                    .tried
                    .iter()
                    .any(|existing| existing.0.as_str() == candidate.0.as_str())
                {
                    unlock.tried.push(candidate);
                }
            }
        }

        // Try already-entered passwords on any remaining locked keys before
        // prompting again.
        while let Some(&next_index) = unlock.pending.front() {
            let mut matched = None;
            for password in &unlock.tried {
                match self.check_unlock(&unlock, next_index, &password.0) {
                    Ok(()) => {
                        matched = Some(clone_password(password));
                        break;
                    }
                    Err(VerifyError::Password) => {}
                    Err(VerifyError::Failed(message)) => {
                        let password = clone_password(password);
                        self.unusable_key(unlock, next_index, password, message);
                        return;
                    }
                }
            }
            if let Some(password) = matched {
                unlock.pending.pop_front();
                unlock.unlocked.push((next_index, password));
            } else {
                self.set_modal(Modal::KeyUnlock(unlock));
                return;
            }
        }

        self.finish_unlock(unlock);
    }

    /// Goes on with the copy or conversion once no key is left to unlock.
    fn finish_unlock(&mut self, unlock: KeyUnlock) {
        let KeyUnlock {
            purpose, unlocked, ..
        } = unlock;
        let passwords: Vec<(usize, &str)> = unlocked
            .iter()
            .map(|(index, password)| (*index, password.0.as_str()))
            .collect();
        match purpose {
            UnlockPurpose::Convert {
                save_as,
                path,
                target,
            } => {
                self.finish_converted(Some(save_as), path, target, &passwords);
            }
            UnlockPurpose::Copy { selection, picked } => {
                self.finish_copy(*selection, picked, &passwords);
            }
        }
    }

    /// Cancels the copy or conversion, dropping every password typed. A
    /// copy returns to the entry list, unless the source has a single entry;
    /// a conversion returns to the "save as" prompt.
    fn abandon_unlock(&mut self, unlock: KeyUnlock) {
        match unlock.purpose {
            UnlockPurpose::Copy { selection, .. } if selection.entries().len() > 1 => {
                self.set_modal(Modal::Copying(*selection));
            }
            UnlockPurpose::Copy { .. } => {}
            UnlockPurpose::Convert { save_as, .. } => {
                self.set_modal(Modal::SaveAs(save_as));
            }
        }
    }

    /// Handles the key at `index`, which `password` opened but which cannot
    /// be copied or converted. A copy of several entries goes on as a copy
    /// does when an entry fails: the entries before it are imported and the
    /// message names it. Anything else is cancelled with `message`.
    fn unusable_key(
        &mut self,
        mut unlock: KeyUnlock,
        index: usize,
        password: Password,
        message: String,
    ) {
        if let UnlockPurpose::Copy { picked, .. } = &unlock.purpose
            && picked.len() > 1
        {
            unlock.pending.clear();
            unlock.unlocked.push((index, password));
            self.finish_unlock(unlock);
            return;
        }
        self.message = Some((message, true));
        self.abandon_unlock(unlock);
    }

    fn check_unlock(
        &self,
        unlock: &KeyUnlock,
        index: usize,
        password: &str,
    ) -> Result<(), VerifyError> {
        match &unlock.purpose {
            UnlockPurpose::Convert { target, .. } => {
                let Some(document) = &self.document else {
                    return Err(VerifyError::Failed("No keystore is open.".into()));
                };
                verify_key(
                    document,
                    &self.entries[index],
                    index,
                    password,
                    Some(*target),
                )
            }
            UnlockPurpose::Copy { selection, .. } => verify_key(
                selection.source(),
                &selection.entries()[index],
                index,
                password,
                None,
            ),
        }
    }
}
