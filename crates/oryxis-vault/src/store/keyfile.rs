//! `vault.db.key`: what opens a sealed vault file, and how the state of
//! a vault file is told from the outside.
//!
//! A vault with a master password is encrypted whole (`super::sealed`)
//! under two random keys: the FILE key, which SQLite's page cipher uses,
//! and the FIELD key, the vault's own `master_key` (per-field encryption,
//! the recordings' content key, the MCP consent tags). Both travel in this
//! small file, wrapped with a key derived from the password by Argon2id.
//! The app's password change replaces both keys and encrypts the vault anew
//! (`VaultStore::change_password_and_keys`), so an old copy of this file
//! opens nothing of it afterwards.
//!
//! **The unwrap is the password check.** A payload that does not open is a
//! wrong password; one that opens beside a vault that does not is damage
//! ([`VaultError::Corrupt`]) or a key file from elsewhere
//! ([`VaultError::KeyFileMismatch`]). The three are never confused, because
//! one is retyped, one is repaired and one is looked for on a backup.
//!
//! The file ends with a plain checksum, so a damaged key file is seen as
//! one and `vault.db.key.bak` (the same bytes) used instead, rather than
//! reading as "wrong password" for good. The checksum protects nothing
//! else: the AEAD does, with every byte before the nonce as its associated
//! data.
//!
//! **Losing both files loses the vault.** That is the design (there is no
//! recovery), so nothing here ever creates a vault over, or beside, a key
//! file whose vault is not there.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::Payload;
use sha2::{Digest, Sha256};

use super::*;

const MAGIC: &[u8; 8] = b"OXVLTKEY";
const FORMAT: u16 = 1;
/// The page cipher the file is sealed with (sqlite3mc's `chacha20`).
const CIPHER_CHACHA20: u8 = 1;
const FILE_ID_LEN: usize = 16;
/// magic, format, cipher, reserved, m/t/p, salt, file id: everything the
/// AEAD binds.
const BOUND_LEN: usize = 8 + 2 + 1 + 1 + 12 + SALT_LEN + FILE_ID_LEN;
const WRAPPED_LEN: usize = 2 * KEY_LEN + 16;
const CHECKSUM_LEN: usize = 32;
const FILE_LEN: usize = BOUND_LEN + NONCE_LEN + WRAPPED_LEN + CHECKSUM_LEN;

/// The key file beside a vault, and its copy.
pub(super) const KEY: &str = ".key";
pub(super) const KEY_BAK: &str = ".key.bak";

/// The key of a sealed file: what the page cipher runs on, and the 16
/// bytes the file opens with. The cipher stores its salt there; choosing
/// it here pairs the key file with the one database it belongs to.
#[derive(Clone)]
pub(crate) struct FileKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) id: [u8; FILE_ID_LEN],
}

impl FileKey {
    pub(super) fn generate() -> Result<Self, VaultError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        os_random(&mut *key)?;
        let mut id = [0u8; FILE_ID_LEN];
        os_random(&mut id)?;
        Ok(Self { key, id })
    }

    /// The key as sqlite3mc takes it: `raw:hex:` skips the cipher's own
    /// password derivation, and the salt follows the key.
    pub(super) fn cipher_text(&self) -> Zeroizing<String> {
        // Sized up front: a reallocation would leave a copy behind.
        let mut out = Zeroizing::new(String::with_capacity(8 + 2 * (KEY_LEN + FILE_ID_LEN)));
        out.push_str("raw:hex:");
        push_hex(&mut out, &*self.key);
        push_hex(&mut out, &self.id);
        out
    }
}

/// What an unlocked vault opens with, for a second handle on the same
/// vault (the agent, the sync engine, a rebuild) that should neither hold
/// the master password nor pay for deriving it again
/// ([`VaultStore::keys`], [`VaultStore::unlock_with_keys`]). Wiped on
/// drop. No `Debug`, on purpose.
#[derive(Clone)]
pub struct VaultKeys {
    /// `None` for a vault that is not sealed.
    pub(super) file: Option<FileKey>,
    pub(super) field: Zeroizing<[u8; KEY_LEN]>,
}

impl VaultKeys {
    /// These keys as one line of text, for the pipe to the process that
    /// takes over from this one ([`Self::from_handover`]). Never for a file.
    pub fn to_handover(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(2 * (2 * KEY_LEN + FILE_ID_LEN)));
        push_hex(&mut out, &*self.field);
        if let Some(file) = &self.file {
            push_hex(&mut out, &*file.key);
            push_hex(&mut out, &file.id);
        }
        out
    }

    pub fn from_handover(text: &str) -> Option<Self> {
        let text = text.trim().as_bytes();
        let mut bytes = Zeroizing::new([0u8; 2 * KEY_LEN + FILE_ID_LEN]);
        if text.len() != 2 * KEY_LEN && text.len() != 2 * bytes.len() {
            return None;
        }
        for (byte, pair) in bytes.iter_mut().zip(text.as_chunks::<2>().0) {
            let digit = |c: u8| char::from(c).to_digit(16);
            *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        let mut field = Zeroizing::new([0u8; KEY_LEN]);
        field.copy_from_slice(&bytes[..KEY_LEN]);
        let file = (text.len() == 2 * bytes.len()).then(|| {
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&bytes[KEY_LEN..2 * KEY_LEN]);
            FileKey { key, id: bytes[2 * KEY_LEN..].try_into().expect("the id's length") }
        });
        Some(Self { file, field })
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 15)] as char);
    }
}

/// A parsed key file.
#[derive(Clone)]
pub(super) struct KeyHeader {
    pub(super) params: KdfParams,
    pub(super) file_id: [u8; FILE_ID_LEN],
    bytes: [u8; FILE_LEN],
}

impl KeyHeader {
    /// `None` when `bytes` are not an intact key file of a format this
    /// build knows.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; FILE_LEN] = bytes.try_into().ok()?;
        let (body, checksum) = bytes.split_at(FILE_LEN - CHECKSUM_LEN);
        if Sha256::digest(body).as_slice() != checksum
            || &body[..8] != MAGIC
            || body[8..10] != FORMAT.to_le_bytes()
            || body[10] != CIPHER_CHACHA20
        {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(body[at..at + 4].try_into().expect("four bytes"));
        let params = KdfParams { m_kib: word(12), t: word(16), p: word(20) };
        // Bounded BEFORE Argon2 runs on them: a tampered file must not ask
        // for all the memory there is.
        params.check().ok()?;
        let file_id = body[24 + SALT_LEN..BOUND_LEN].try_into().expect("the id's length");
        Some(Self { params, file_id, bytes })
    }

    /// Wrap `keys` under `password` with a fresh salt, and prove the
    /// result opens before anyone relies on it.
    fn wrap(
        file: &FileKey,
        field: &[u8; KEY_LEN],
        password: &str,
        params: KdfParams,
    ) -> Result<Self, VaultError> {
        params.check()?;
        let mut salt = [0u8; SALT_LEN];
        os_random(&mut salt)?;
        let mut nonce = [0u8; NONCE_LEN];
        os_random(&mut nonce)?;

        let mut bytes = Vec::with_capacity(FILE_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&FORMAT.to_le_bytes());
        bytes.extend_from_slice(&[CIPHER_CHACHA20, 0]);
        for word in [params.m_kib, params.t, params.p] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&file.id);

        let kek = Zeroizing::new(derive_key_with_params(password.as_bytes(), &salt, params)?);
        let mut payload = Zeroizing::new([0u8; 2 * KEY_LEN]);
        payload[..KEY_LEN].copy_from_slice(&*file.key);
        payload[KEY_LEN..].copy_from_slice(field);
        let wrapped = cipher(&kek)?
            .encrypt(&Nonce::from(nonce), Payload { msg: &*payload, aad: &bytes })
            .map_err(|e| VaultError::Crypto(format!("Wrap the vault key: {e}")))?;
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&wrapped);
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);

        let header = Self::parse(&bytes).ok_or_else(|| VaultError::Crypto("malformed vault key file".into()))?;
        if header.open_with(&kek)?.as_slice() != payload.as_slice() {
            return Err(VaultError::Crypto("the vault key file does not open".into()));
        }
        Ok(header)
    }

    fn open_with(&self, kek: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (aad, rest) = self.bytes[..FILE_LEN - CHECKSUM_LEN].split_at(BOUND_LEN);
        let (nonce, wrapped) = rest.split_at(NONCE_LEN);
        cipher(kek)?
            .decrypt(
                &Nonce::try_from(nonce).expect("nonce length is a constant"),
                Payload { msg: wrapped, aad },
            )
            .map(Zeroizing::new)
            .map_err(|_| VaultError::InvalidPassword)
    }

    /// The vault's keys, or [`VaultError::InvalidPassword`].
    pub(super) fn unwrap(&self, password: &str) -> Result<VaultKeys, VaultError> {
        // Never wrapped under one, and asked at every start of a vault that
        // may have none: not worth an Argon2.
        if password.is_empty() {
            return Err(VaultError::InvalidPassword);
        }
        let salt = &self.bytes[24..24 + SALT_LEN];
        let kek = Zeroizing::new(derive_key_with_params(password.as_bytes(), salt, self.params)?);
        let payload = self.open_with(&kek)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&payload[..KEY_LEN]);
        let mut field = Zeroizing::new([0u8; KEY_LEN]);
        field.copy_from_slice(&payload[KEY_LEN..]);
        Ok(VaultKeys { file: Some(FileKey { key, id: self.file_id }), field })
    }
}

fn cipher(kek: &[u8; KEY_LEN]) -> Result<ChaCha20Poly1305, VaultError> {
    ChaCha20Poly1305::new_from_slice(kek).map_err(|e| VaultError::Crypto(format!("Cipher init: {e}")))
}

/// `path`'s name with `suffix` added.
pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

/// The key file's bytes, `None` when it is not there. Any other failure is
/// an error: a file that is only unreadable right now must not send the
/// caller to the copy, which may still hold the previous password.
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, VaultError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// One of the two key files beside `db`, `None` when it is not there or
/// not intact.
pub(super) fn read_one(db: &Path, suffix: &str) -> Result<Option<KeyHeader>, VaultError> {
    Ok(read_optional(&sibling(db, suffix))?.as_deref().and_then(KeyHeader::parse))
}

/// The key file of the sealed vault at `db`: `.key`, or its copy when
/// `.key` is missing, damaged or the key of another vault file.
pub(super) fn read(db: &Path) -> Result<KeyHeader, VaultError> {
    let id = sealed::file_id(db)?;
    let mut foreign = false;
    for suffix in [KEY, KEY_BAK] {
        match read_one(db, suffix)? {
            Some(header) if sealed::same_file(&header.file_id, &id) => return Ok(header),
            Some(_) => foreign = true,
            None => {}
        }
    }
    Err(if foreign { VaultError::KeyFileMismatch } else { VaultError::KeyFileMissing })
}

/// Write the key file of the vault at `db`: `.key` first, durable and
/// read back, then the copy. A crash between the two leaves the previous
/// copy, which nothing reads while `.key` is good and which
/// [`repair_copies`] renews at the next unlock.
pub(super) fn write(
    db: &Path,
    file: &FileKey,
    field: &[u8; KEY_LEN],
    password: &str,
    params: KdfParams,
) -> Result<(), VaultError> {
    let header = KeyHeader::wrap(file, field, password, params)?;
    write_one(&sibling(db, KEY), &header.bytes)?;
    // The copy is a convenience: `.key` is in place and good. One that
    // could not be renewed still opens with the PREVIOUS password, so it
    // goes; the next unlock makes another.
    let bak = sibling(db, KEY_BAK);
    if let Err(e) = write_one(&bak, &header.bytes) {
        tracing::warn!("could not write the copy of the vault's key file: {e}");
        let _ = std::fs::remove_file(&bak);
    }
    Ok(())
}

/// Write the key file of the file about to replace the sealed vault at
/// `db`, whose own is `current`: `.key` is the new one, the copy stays the
/// old one until the replacement is done ([`repair_copies`] then renews
/// it), so that each of the two files has its key beside it throughout.
pub(super) fn write_beside(
    db: &Path,
    current: &KeyHeader,
    file: &FileKey,
    field: &[u8; KEY_LEN],
    password: &str,
    params: KdfParams,
) -> Result<(), VaultError> {
    let header = KeyHeader::wrap(file, field, password, params)?;
    replace_copy(db, current)?;
    write_one(&sibling(db, KEY), &header.bytes)
}

/// After a replacement that did not happen: `.key` is `current` again.
/// Failing costs nothing, the copy has it and the next unlock tries again.
pub(super) fn put_back(db: &Path, current: &KeyHeader) {
    if let Err(e) = write_one(&sibling(db, KEY), &current.bytes) {
        tracing::warn!("could not put the vault's key file back: {e}");
    }
}

/// Make `.key.bak` say what `good` says. One there that a kept copy of the
/// vault still needs is put aside first: a rebuild's `.damaged-*` opens with
/// the key of its time and no other.
fn replace_copy(db: &Path, good: &KeyHeader) -> Result<(), VaultError> {
    let bak = sibling(db, KEY_BAK);
    let there = read_optional(&bak)?;
    if there.as_deref() == Some(good.bytes.as_slice()) {
        return Ok(());
    }
    if there.as_deref().and_then(KeyHeader::parse).is_some_and(|old| {
        old.file_id != good.file_id && sealed::kept_copy_needs(db, &old.file_id)
    }) {
        sealed::put_key_aside(db, KEY_BAK)?;
    }
    write_one(&bak, &good.bytes)
}

/// The key file at exactly `path`, if it is one.
pub(super) fn parse_at(path: &Path) -> Option<KeyHeader> {
    KeyHeader::parse(&std::fs::read(path).ok()?)
}

fn write_one(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let tmp = sibling(path, &format!(".tmp-{}", std::process::id()));
    let written = (|| -> Result<(), VaultError> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut out = options.open(&tmp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        // Read back while the old one is still in place: after the rename
        // there is nothing left to refuse, and an error then would say the
        // password did not change when it did.
        if std::fs::read(&tmp)? != bytes {
            return Err(VaultError::Io(std::io::Error::other("the vault's key file did not read back as written")));
        }
        match sealed::rename_over(&tmp, path) {
            // Reported as failed, and done (a network drive can do that).
            Err(e) if !std::fs::read(path).is_ok_and(|now| now == bytes) => return Err(e.into()),
            _ => {}
        }
        sealed::sync_dir(path);
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// After an unlock that `used` opened: put back whichever of the two files
/// is missing, damaged or behind. The file on disk now wins over `used`,
/// which another process may have replaced meanwhile (a password change).
pub(super) fn repair_copies(db: &Path, used: &KeyHeader) {
    let repair = || -> Result<(), VaultError> {
        let current = read_one(db, KEY)?;
        if current.as_ref().is_some_and(|c| c.file_id != used.file_id) {
            sealed::put_key_aside(db, KEY)?;
        }
        let good = match current.filter(|c| c.file_id == used.file_id) {
            Some(current) => current,
            None => {
                write_one(&sibling(db, KEY), &used.bytes)?;
                used.clone()
            }
        };
        replace_copy(db, &good)
    };
    if let Err(e) = repair() {
        tracing::warn!("could not repair the vault's key files: {e}");
    }
}

/// What a vault file is, read without a password and without writing.
pub(super) enum FileState {
    /// No file (or an empty one), and nothing that says there was one.
    New,
    /// A plain SQLite file. A key file beside it is not its own business
    /// (left by a crash at the very end of removing a password): ignored.
    Plain,
    Sealed(Box<KeyHeader>),
}

/// Decided by the vault file's own first bytes, never by the key file: a
/// key file can be left behind or lost, the bytes cannot lie about what
/// opens them.
pub(super) fn file_state(db: &Path) -> Result<FileState, VaultError> {
    let len = match std::fs::metadata(db) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    if len == 0 {
        // A key file, or a half-done conversion, with no vault: a drive
        // that is not plugged in, a file moved without its companions. An
        // empty vault made here would look like everything was lost, and
        // setting it up would overwrite the only key of the real one.
        let left = [KEY, KEY_BAK, sealed::SEALING, rebuild::REBUILDING];
        if left.iter().any(|suffix| sibling(db, suffix).exists()) {
            return Err(VaultError::VaultFileMissing);
        }
        return Ok(FileState::New);
    }
    if sealed::is_plain(db)? {
        return Ok(FileState::Plain);
    }
    Ok(FileState::Sealed(Box::new(read(db)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KdfParams = KdfParams::DEFAULT;

    fn wrapped() -> (FileKey, [u8; KEY_LEN], KeyHeader) {
        let file = FileKey::generate().unwrap();
        let field = [7u8; KEY_LEN];
        let header = KeyHeader::wrap(&file, &field, "right", CHEAP).unwrap();
        (file, field, header)
    }

    #[test]
    fn a_wrapped_key_opens_with_its_password_only() {
        let (file, field, header) = wrapped();
        let keys = header.unwrap("right").unwrap();
        assert_eq!(*keys.field, field);
        let opened = keys.file.unwrap();
        assert!(*opened.key == *file.key && opened.id == file.id);
        assert!(matches!(header.unwrap("wrong"), Err(VaultError::InvalidPassword)));
    }

    #[test]
    fn any_damaged_byte_is_damage_and_not_a_wrong_password() {
        let (_, _, header) = wrapped();
        for at in 0..FILE_LEN {
            let mut bytes = header.bytes;
            bytes[at] ^= 1;
            assert!(KeyHeader::parse(&bytes).is_none(), "byte {at}");
        }
        assert!(KeyHeader::parse(&header.bytes[..FILE_LEN - 1]).is_none());
        assert!(KeyHeader::parse(&[]).is_none());
    }

    /// A rewritten checksum gets past the parser, never past the AEAD.
    #[test]
    fn the_cleartext_fields_are_bound_to_the_payload() {
        let (_, _, header) = wrapped();
        for at in [24, 24 + SALT_LEN, BOUND_LEN, BOUND_LEN + NONCE_LEN] {
            let mut bytes = header.bytes;
            bytes[at] ^= 1;
            let sum = Sha256::digest(&bytes[..FILE_LEN - CHECKSUM_LEN]);
            bytes[FILE_LEN - CHECKSUM_LEN..].copy_from_slice(&sum);
            let forged = KeyHeader::parse(&bytes).expect("parses");
            assert!(matches!(forged.unwrap("right"), Err(VaultError::InvalidPassword)), "byte {at}");
        }
    }

    #[test]
    fn unreasonable_kdf_parameters_are_refused_before_they_run() {
        let (_, _, header) = wrapped();
        for (at, value) in [(12, u32::MAX), (12, 8), (16, 1_000), (16, 1), (20, 64), (20, 0)] {
            let mut bytes = header.bytes;
            bytes[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
            let sum = Sha256::digest(&bytes[..FILE_LEN - CHECKSUM_LEN]);
            bytes[FILE_LEN - CHECKSUM_LEN..].copy_from_slice(&sum);
            assert!(KeyHeader::parse(&bytes).is_none(), "{at}: {value}");
        }
    }
}
