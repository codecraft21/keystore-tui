use std::borrow::Cow;

use super::*;

const MAX_BER_OCTET_DEPTH: usize = 64;

/// Why an encrypted safe could not be read.
pub(super) enum SafeError {
    /// The safe is malformed, or uses unsupported or excessive parameters.
    Unreadable,
    /// Decryption failed, as it does for most wrong passwords.
    Decryption,
}

pub(super) fn decrypt_safe(
    content: &[u8],
    password: &[u8],
    remaining_iterations: &mut u64,
) -> Result<(Vec<u8>, u32), SafeError> {
    let unreadable = |_| SafeError::Unreadable;
    let mut reader = Reader::new(content);
    let mut sequence = reader.read_sequence().map_err(unreadable)?;
    let _version = sequence.read_integer().map_err(unreadable)?;
    let mut info = sequence.read_sequence().map_err(unreadable)?;
    let _content_type = info.read_oid().map_err(unreadable)?;
    let algorithm = AlgorithmIdentifier::parse(&mut info).map_err(unreadable)?;
    let ciphertext = read_encrypted_content(&mut info)?;
    pbe_decrypt_with_budget(
        &algorithm,
        &ciphertext,
        password,
        Some(remaining_iterations),
    )
}

fn collect_constructed_octets(
    content: &[u8],
    next_depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let mut segments = Reader::new(content);
    while !segments.is_empty() {
        let (segment_tag, segment) = segments.read_tlv()?;
        collect_octets_into(segment_tag, segment, next_depth, out)?;
    }
    Ok(())
}

fn collect_octets_into(
    tag: der::Tag,
    content: &[u8],
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    if depth > MAX_BER_OCTET_DEPTH {
        return Err(CryptoError::StrError("asn1: nesting too deep"));
    }
    if tag.class != der::Class::Universal || tag.number != 0x04 {
        return Err(CryptoError::StrError("asn1: unexpected tag"));
    }
    if !tag.constructed {
        out.extend_from_slice(content);
        return Ok(());
    }
    collect_constructed_octets(content, depth + 1, out)
}

/// Reads an OCTET STRING, borrowing the DER primitive slice without copying
/// and concatenating BER constructed segments only when needed.
pub(super) fn read_octet_string_cow<'a>(
    reader: &mut Reader<'a>,
) -> Result<Cow<'a, [u8]>, CryptoError> {
    let (tag, content) = reader.read_tlv()?;
    if tag.class != der::Class::Universal || tag.number != 0x04 {
        return Err(CryptoError::StrError("asn1: unexpected tag"));
    }
    if !tag.constructed {
        return Ok(Cow::Borrowed(content));
    }
    // Constructed segments plus their TLV headers cannot exceed `content.len()`,
    // so preallocating avoids reallocating buffers that may hold plaintext.
    let mut out = Vec::with_capacity(content.len());
    collect_constructed_octets(content, 1, &mut out)?;
    Ok(Cow::Owned(out))
}

/// Reads `[0] IMPLICIT OCTET STRING` in either DER primitive form (`0x80`) or
/// BER constructed form (`0xA0`, definite or indefinite length, concatenating
/// its OCTET STRING segments).
pub(super) fn read_encrypted_content<'a>(
    info: &mut Reader<'a>,
) -> Result<Cow<'a, [u8]>, SafeError> {
    let unreadable = |_| SafeError::Unreadable;
    let (tag, content) = info.read_tlv().map_err(unreadable)?;
    if tag.class != der::Class::ContextSpecific || tag.number != 0 {
        return Err(SafeError::Unreadable);
    }
    if !tag.constructed {
        return Ok(Cow::Borrowed(content));
    }
    let mut out = Vec::with_capacity(content.len());
    collect_constructed_octets(content, 0, &mut out).map_err(unreadable)?;
    Ok(Cow::Owned(out))
}

/// The PKCS #8 private key `key` as an encoded `EncryptedPrivateKeyInfo`
/// under `password`.
pub(crate) fn encrypt_key(
    key: &[u8],
    password: &[u8],
    rng: &mut impl Rng,
) -> Result<Vec<u8>, WriteError> {
    encrypt_key_with_iterations(key, password, PBE_ITERATIONS, rng)
}

/// The PKCS #8 private key `key` as an encoded `EncryptedPrivateKeyInfo`
/// under `password` using `iterations` PBKDF2 rounds.
pub(super) fn encrypt_key_with_iterations(
    key: &[u8],
    password: &[u8],
    iterations: u32,
    rng: &mut impl Rng,
) -> Result<Vec<u8>, WriteError> {
    let cipher = Pbes2Cipher::Aes256Cbc { iv: Vec::new() };
    encrypt_private_key(key, password, cipher, iterations, rng)
        .map(|encrypted| encrypted.encode())
        .map_err(|_| "the key could not be encrypted")
}

/// The PKCS #8 private key in the encoded `EncryptedPrivateKeyInfo`
/// `encrypted`, or `None` if `password` does not decrypt it.
pub(crate) fn decrypt_key(encrypted: &[u8], password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    decrypt_info(&EncryptedPrivateKeyInfo::parse(encrypted).ok()?, password)
}

pub(super) fn decrypt_info(
    info: &EncryptedPrivateKeyInfo,
    password: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    pbe_decrypt(&info.algorithm, &info.encrypted_data, password)
        .ok()
        .map(|(key, _)| Zeroizing::new(key))
        .filter(|key| is_private_key_info(key))
}

/// Decrypts `ciphertext` as its password-based encryption `algorithm` says,
/// returning the plaintext and the KDF iteration count used.
pub(super) fn pbe_decrypt(
    algorithm: &AlgorithmIdentifier,
    ciphertext: &[u8],
    password: &[u8],
) -> Result<(Vec<u8>, u32), SafeError> {
    pbe_decrypt_with_budget(algorithm, ciphertext, password, None)
}

/// Decrypts `ciphertext` as its password-based encryption `algorithm` says,
/// deducting its iteration count from `budget` before running the KDF.
fn pbe_decrypt_with_budget(
    algorithm: &AlgorithmIdentifier,
    ciphertext: &[u8],
    password: &[u8],
    mut budget: Option<&mut u64>,
) -> Result<(Vec<u8>, u32), SafeError> {
    let unreadable = |_| SafeError::Unreadable;
    let mut check = |iterations: u32, salt: &[u8], block_size: usize| {
        if iterations == 0
            || iterations > MAX_ITERATIONS
            || salt.len() > MAX_SALT_SIZE
            || ciphertext.is_empty()
            || !ciphertext.len().is_multiple_of(block_size)
        {
            return Err(SafeError::Unreadable);
        }
        if let Some(remaining) = budget.as_deref_mut() {
            let cost = u64::from(iterations);
            if cost > *remaining {
                return Err(SafeError::Unreadable);
            }
            *remaining -= cost;
        }
        Ok(())
    };
    let (decrypted, iterations) = if algorithm.oid.matches(oid::OID_PBES2) {
        let pbe = Pbes2::parse(algorithm).map_err(unreadable)?;
        let block_size = match pbe.cipher {
            Pbes2Cipher::Aes128Cbc { .. }
            | Pbes2Cipher::Aes192Cbc { .. }
            | Pbes2Cipher::Aes256Cbc { .. } => 16,
            Pbes2Cipher::DesEde3Cbc { .. } => 8,
        };
        check(pbe.iterations, &pbe.salt, block_size)?;
        (pbe.decrypt(ciphertext, password), pbe.iterations)
    } else {
        let mut pbe = LegacyPbe::parse(algorithm).map_err(unreadable)?;
        if algorithm.oid.matches(PBE_SHA1_128BIT_RC4) {
            pbe.kind = LegacyPbeKind::Rc4_128;
        } else if algorithm.oid.matches(PBE_SHA1_40BIT_RC4) {
            pbe.kind = LegacyPbeKind::Rc4_40;
        }
        let block_size = match pbe.kind {
            LegacyPbeKind::Rc4_40 | LegacyPbeKind::Rc4_128 => 1,
            LegacyPbeKind::DesEde3 | LegacyPbeKind::DesEde2 | LegacyPbeKind::Rc2_40 => 8,
        };
        check(pbe.iterations, &pbe.salt, block_size)?;
        (pbe.decrypt(ciphertext, password), pbe.iterations)
    };
    // An unsupported parameter is not a wrong password; any other failure can be.
    decrypted
        .map(|plaintext| (plaintext, iterations))
        .map_err(|error| match error {
            CryptoError::UnsupportedOperation(_) => SafeError::Unreadable,
            _ => SafeError::Decryption,
        })
}

pub(super) const OTHER_KEY_PASSWORD: WriteError = "A key in this keystore is protected by another password, so the keystore password was not changed.";
pub(super) const UNSUPPORTED_KEY: WriteError = "A key in this keystore uses encryption that is not supported, so the keystore password was not changed.";

/// The value of a key bag, as its `[0]` element, with the key decrypted
/// with `old` and encrypted again with `new`. The decrypted key exists only
/// in memory and is wiped. A secret key is handled as Java stores it: an
/// encrypted PKCS #8 structure inside the secret bag.
pub(super) fn reencrypt_key(
    bag: &Bag,
    old: &[u8],
    new: &[u8],
    rng: &mut impl Rng,
) -> Result<Vec<u8>, WriteError> {
    let secret;
    let (info, is_secret) = match bag {
        Bag::ShroudedKey(info) => (info, false),
        Bag::Secret { oid: kind, value } => {
            secret = secret_info(kind, value).ok_or(UNSUPPORTED_KEY)?;
            (&secret, true)
        }
        _ => return Err(UNSUPPORTED_KEY),
    };
    let (key, old_iterations) = pbe_decrypt(&info.algorithm, &info.encrypted_data, old)
        .map(|(key, iterations)| (Zeroizing::new(key), iterations))
        .map_err(|error| match error {
            SafeError::Unreadable => UNSUPPORTED_KEY,
            SafeError::Decryption => OTHER_KEY_PASSWORD,
        })?;
    // About 1 wrong password in 256 leaves valid padding, and RC4 has none.
    if !is_private_key_info(&key) {
        return Err(OTHER_KEY_PASSWORD);
    }
    let encrypted = encrypt_private_key(
        &key,
        new,
        Pbes2Cipher::Aes256Cbc { iv: Vec::new() },
        old_iterations.max(PBE_ITERATIONS),
        rng,
    )
    .map_err(|_| UNSUPPORTED_KEY)?
    .encode();
    Ok(if is_secret {
        der::explicit(0, &secret_value(&encrypted))
    } else {
        der::explicit(0, &encrypted)
    })
}

/// The encrypted PKCS #8 structure in a secret bag of type `kind` with
/// `value`, as Java stores a secret key. `None` for any other secret.
pub(super) fn secret_info(
    kind: &ObjectIdentifier,
    value: &[u8],
) -> Option<EncryptedPrivateKeyInfo> {
    if !kind.matches(oid::OID_PKCS12_SHROUDED_KEY_BAG) {
        return None;
    }
    Reader::new(value)
        .read_explicit(0)
        .and_then(|mut value| read_octet_string_cow(&mut value))
        .and_then(|der| EncryptedPrivateKeyInfo::parse(&der))
        .ok()
}

/// A secret bag's value around the encoded, encrypted PKCS #8 structure
/// `encrypted`.
pub(super) fn secret_value(encrypted: &[u8]) -> Vec<u8> {
    der::sequence(
        &[
            der::oid(&object_id(oid::OID_PKCS12_SHROUDED_KEY_BAG)),
            der::explicit(0, &der::octet_string(encrypted)),
        ]
        .concat(),
    )
}

/// Whether `content` has the shape of a PKCS #8 `PrivateKeyInfo`: a version,
/// an algorithm, and the key octets, with optional fields after them.
pub(crate) fn is_private_key_info(content: &[u8]) -> bool {
    let mut reader = Reader::new(content);
    let Ok(mut info) = reader.read_sequence() else {
        return false;
    };
    info.read_integer().is_ok()
        && info.read_sequence().is_ok()
        && info.read_octet_string().is_ok()
        && reader.expect_end().is_ok()
}

/// The bag `raw` with `value` as its `[0]` value element. The bag's type and
/// attributes keep their bytes.
pub(super) fn with_value(raw: &[u8], value: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut reader = Reader::new(raw);
    let mut bag = reader.read_sequence()?;
    let id = bag.read_raw_tlv()?;
    bag.read_raw_tlv()?;
    let attributes = if bag.is_empty() {
        &[][..]
    } else {
        bag.read_raw_tlv()?
    };
    Ok(der::sequence(&[id, value, attributes].concat()))
}

/// Whether `content` is a single SafeContents sequence of bags.
pub(super) fn is_safe_contents(content: &[u8]) -> bool {
    let mut reader = Reader::new(content);
    let Ok(mut bags) = reader.read_sequence() else {
        return false;
    };
    while !bags.is_empty() {
        if bags.read_sequence().is_err() {
            return false;
        }
    }
    reader.expect_end().is_ok()
}
