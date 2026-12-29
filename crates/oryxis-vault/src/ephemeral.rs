//! A key that exists only inside one process, for data that must not
//! reach the disk in the clear while the vault holds no key of its own.
//!
//! The soft lock zeroizes the master key and keeps the live sessions;
//! anything they produce meanwhile (a recording, above all) can neither
//! be sealed with the vault's key nor sit in memory without bound. This
//! key fills that window: random, never written anywhere, gone with the
//! process. A file sealed under it is exactly as readable at rest as the
//! process's own memory, which is the posture the lock already accepts,
//! and unreadable to the next launch, whose job is to delete it.
//!
//! The format is the vault's own derived-key field format
//! (`encrypt_with_key`), so there is one AEAD construction in the crate,
//! not two.

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::store::{decrypt_with_key, encrypt_with_key, os_random, VaultError, VaultStore};

/// Domain separation for [`EphemeralKey::seal_key`], and what a blob sealed
/// to one starts with (the field layout starts with its own version).
const SEAL_KEY_CONTEXT: &[u8] = b"oryxis.seal_key.v1";
const SEALED_TO_KEY: u8 = b'B';

/// Domain separation for [`VaultStore::local_files_key`], so this use of
/// the master key can never collide with another derivation from it.
const LOCAL_FILES_CONTEXT: &[u8] = b"oryxis.local_files.v1";

/// The `vault_meta` row that keeps the [`VaultStore::local_files_key`]s of
/// before the vault's password was set, changed or removed: 32 bytes each,
/// encrypted like a field.
pub(crate) const EARLIER_KEYS: &str = "earlier_files_keys";

/// 256 bits from the OS RNG, zeroized on drop.
pub struct EphemeralKey([u8; 32]);

impl EphemeralKey {
    pub fn generate() -> Result<Self, VaultError> {
        let mut key = [0u8; 32];
        os_random(&mut key)?;
        Ok(Self(key))
    }

    /// Seal `plaintext`: tag + random nonce + ciphertext, the vault's
    /// derived-key field layout.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        encrypt_with_key(plaintext, &self.0)
    }

    /// Inverse of [`Self::seal`] and of [`SealKey::seal`]. A blob sealed
    /// under another key, or touched since, fails rather than decrypting to
    /// noise.
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        if let Some((sender, sealed)) =
            blob.strip_prefix(&[SEALED_TO_KEY]).and_then(|rest| rest.split_first_chunk::<32>())
        {
            let shared = self.private().diffie_hellman(&PublicKey::from(*sender));
            return decrypt_with_key(sealed, boxed_key(shared.as_bytes(), sender, &self.seal_key().0).as_slice());
        }
        decrypt_with_key(blob, &self.0)
    }

    /// The half of this key that may lie on the disk in the clear: it seals
    /// and opens nothing.
    pub fn seal_key(&self) -> SealKey {
        SealKey(PublicKey::from(&self.private()).to_bytes())
    }

    fn private(&self) -> StaticSecret {
        StaticSecret::from(derive(&self.0, &[SEAL_KEY_CONTEXT]))
    }
}

/// Seals what only the [`EphemeralKey`] it came from opens
/// (X25519 with a key pair of its own per blob, then the field layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealKey(pub [u8; 32]);

impl SealKey {
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let own = EphemeralKey::generate()?.private();
        let sender = PublicKey::from(&own).to_bytes();
        let shared = own.diffie_hellman(&PublicKey::from(self.0));
        let sealed = encrypt_with_key(plaintext, boxed_key(shared.as_bytes(), &sender, &self.0).as_slice())?;
        Ok([&[SEALED_TO_KEY], &sender[..], &sealed].concat())
    }
}

fn boxed_key(shared: &[u8], sender: &[u8; 32], to: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive(shared, &[SEAL_KEY_CONTEXT, sender, to]))
}

impl VaultStore {
    /// The key for files that belong to this vault but have to sit beside
    /// it (an edited remote file that was not sent back before the lock, a
    /// managed kubeconfig): the same on every unlock, so a later process
    /// can open them again. Needs the vault unlocked.
    pub fn local_files_key(&self) -> Result<EphemeralKey, VaultError> {
        Ok(files_key_of(self.require_unlocked()?))
    }

    /// The keys files were sealed with before the vault's own key changed,
    /// newest first: a file kept beside the vault cannot be rewritten in
    /// the same step as the vault, so what opens it has to outlive the
    /// change. [`Self::forget_earlier_files_keys`] once none is left.
    pub fn earlier_files_keys(&self) -> Result<Vec<EphemeralKey>, VaultError> {
        let key = self.require_unlocked()?;
        let Some(sealed) = self.earlier_keys_row()? else {
            return Ok(Vec::new());
        };
        let all = Zeroizing::new(decrypt_with_key(&sealed, key)?);
        Ok(all.as_chunks::<32>().0.iter().map(|k| EphemeralKey(*k)).collect())
    }

    pub fn forget_earlier_files_keys(&self) -> Result<(), VaultError> {
        self.require_unlocked()?;
        self.db().execute("DELETE FROM vault_meta WHERE key = ?1", [EARLIER_KEYS])?;
        Ok(())
    }

    /// The vault's key goes from `old` to `new`, in the caller's
    /// transaction and after its fields were converted: remember what the
    /// old one opened.
    pub(crate) fn keep_files_key(&self, old: &[u8], new: &[u8]) -> Result<(), VaultError> {
        let mut all = Zeroizing::new(files_key_of(old).0.to_vec());
        // Those it had itself. One that does not read is lost already.
        if let Some(before) = self.earlier_keys_row()?.and_then(|row| decrypt_with_key(&row, new).ok()) {
            all.extend_from_slice(&Zeroizing::new(before));
        }
        self.db().execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            rusqlite::params![EARLIER_KEYS, encrypt_with_key(&all, new)?],
        )?;
        Ok(())
    }

    fn earlier_keys_row(&self) -> Result<Option<Vec<u8>>, VaultError> {
        use rusqlite::OptionalExtension as _;
        Ok(self
            .db()
            .query_row("SELECT value FROM vault_meta WHERE key = ?1", [EARLIER_KEYS], |row| row.get(0))
            .optional()?)
    }
}

fn files_key_of(master: &[u8]) -> EphemeralKey {
    EphemeralKey(derive(master, &[LOCAL_FILES_CONTEXT]))
}

fn derive(key: &[u8], context: &[&[u8]]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::digest::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key size");
    for part in context {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

impl Drop for EphemeralKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for EphemeralKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::EphemeralKey;

    #[test]
    fn a_sealed_blob_opens_under_its_own_key_only() {
        let key = EphemeralKey::generate().expect("rng");
        let other = EphemeralKey::generate().expect("rng");
        let blob = key.seal(b"recorded while locked").expect("seal");
        assert_ne!(&blob[..], b"recorded while locked");
        assert_eq!(key.open(&blob).expect("open"), b"recorded while locked");
        assert!(other.open(&blob).is_err(), "another process's key read the blob");
    }

    #[test]
    fn a_touched_blob_is_refused() {
        let key = EphemeralKey::generate().expect("rng");
        let mut blob = key.seal(b"payload").expect("seal");
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(key.open(&blob).is_err());
    }

    #[test]
    fn a_vaults_file_key_survives_a_lock_and_needs_the_password() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("vault.db");
        let mut vault = crate::VaultStore::open(&path).expect("open");
        vault.set_master_password("a-test-password").expect("set");
        let blob = vault.local_files_key().expect("key").seal(b"edited").expect("seal");
        vault.lock();
        assert!(vault.local_files_key().is_err(), "a locked vault gave its file key");
        vault.unlock("a-test-password").expect("unlock");
        assert_eq!(vault.local_files_key().expect("key").open(&blob).expect("open"), b"edited");
        // Another vault's key is another key.
        let mut other = crate::VaultStore::open(dir.path().join("other.db")).expect("open");
        other.set_master_password("a-test-password").expect("set");
        assert!(other.local_files_key().expect("key").open(&blob).is_err());
    }

    #[test]
    fn what_is_sealed_to_the_open_half_needs_the_whole_key() {
        let key = EphemeralKey::generate().expect("rng");
        let open_half = key.seal_key();
        let blob = open_half.seal(b"left by a crash").expect("seal");
        assert_eq!(key.open(&blob).expect("open"), b"left by a crash");
        assert!(EphemeralKey::generate().expect("rng").open(&blob).is_err());
        assert!(EphemeralKey(open_half.0).open(&blob).is_err(), "the half on the disk opened it");
        for at in [0, 1, 40, blob.len() - 1] {
            let mut touched = blob.clone();
            touched[at] ^= 1;
            assert!(key.open(&touched).is_err(), "byte {at}");
        }
        // A plain seal whose nonce happens to look like one is not affected.
        assert_eq!(key.open(&key.seal(b"x").expect("seal")).expect("open"), b"x");
    }

    #[test]
    fn two_seals_of_one_payload_differ() {
        let key = EphemeralKey::generate().expect("rng");
        let a = key.seal(b"same").expect("seal");
        let b = key.seal(b"same").expect("seal");
        assert_ne!(a, b, "a repeated nonce");
    }
}
