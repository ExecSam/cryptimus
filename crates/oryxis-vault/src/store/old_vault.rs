//! A vault file from before files were encrypted, for tests here and in the
//! app.

use std::path::Path;

use zeroize::Zeroizing;

use super::*;

/// A vault with a master password as builds before sealed files made it:
/// plain file, field key derived from the password, `password_check` row.
pub fn old_password_vault(path: &Path, password: &str) -> VaultStore {
    let mut v = VaultStore::open(path).unwrap();
    v.attach_device(None);
    let mut salt = [0u8; SALT_LEN];
    os_random(&mut salt).unwrap();
    let key = derive_key_with_params(password.as_bytes(), &salt, KdfParams::DEFAULT).unwrap();
    v.write_password_rows(&salt, KdfParams::DEFAULT, &key).unwrap();
    v.write_password_flag(true).unwrap();
    v.master_key = Some(Zeroizing::new(key.to_vec()));
    v
}
