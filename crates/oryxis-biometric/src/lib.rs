//! Local app-unlock backed by the operating system's biometric / keystore.
//!
//! # What this is (and is not)
//!
//! This is **local app unlock**, not SSH authentication and not a second
//! encryption factor. The vault is, and stays, encrypted under the master
//! password. Biometric unlock keeps that password in an OS-protected form
//! and hands it back after a platform user-presence check, to be fed into
//! the ordinary [`VaultStore::unlock`](../oryxis_vault) path. A
//! biometric-unlocked session is equivalent to one the user typed the
//! password into.
//!
//! # Security model
//!
//! How strongly the secret is held differs per platform, and the app says
//! so next to the switch:
//!
//! - **Windows** ([`WindowsHello`]): a per-vault Windows Hello key signs a
//!   stored challenge, the signature is the key the password is encrypted
//!   under, and only the challenge and the ciphertext are stored. Signing is
//!   what raises the Hello prompt, so nothing (this app included) reads the
//!   password without a gesture. The format is in `wrap.rs`.
//! - **macOS** ([`TouchId`]): the master password lives in the login
//!   Keychain, whose ACL makes macOS ask before another program reads it.
//!   The Touch ID prompt is raised by the app ahead of the read; the item
//!   is not bound to it (`macos.rs` says why it cannot be in an ad-hoc
//!   signed build).
//! - **Linux** ([`SecretServiceStore`]): the freedesktop Secret Service
//!   (login keyring). No check of any kind while the login session is
//!   unlocked: every program in it can read the secret.
//!
//! None of this covers a session that is already open: while the vault is
//! unlocked its password is in the app's memory.
//!
//! # Orchestration
//!
//! [`BiometricVault`] is the platform-independent orchestrator: it owns a
//! [`BiometricProvider`] and a per-vault `account` string (so two vaults
//! never collide in the shared store) and encodes the lifecycle the app
//! drives: enroll after a password unlock, retrieve to unlock, refresh on
//! a master-password rotation, disable on opt-out. The lifecycle is unit
//! tested against an in-memory mock, so a regression (e.g. a rotation
//! that forgets to update the stored secret) is caught without any OS
//! keystore present.

mod provider;
// Only Windows has a keystore that signs and does not store.
#[cfg(any(windows, test))]
mod wrap;

#[cfg(test)]
mod mock;
#[cfg(test)]
mod tests;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub use provider::{BioError, BiometricProvider, UnavailableProvider};
use zeroize::Zeroizing;

/// Return the platform's default biometric provider. On an unsupported
/// target this is [`UnavailableProvider`], whose `is_available()` is
/// always `false`, so the caller simply never offers the feature.
pub fn default_provider() -> Box<dyn BiometricProvider> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsHello::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::TouchId::new())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Box::new(linux::SecretServiceStore::new())
    }
    #[cfg(not(any(windows, target_os = "macos", all(unix, not(target_os = "macos")))))]
    {
        Box::new(UnavailableProvider)
    }
}

/// Platform-independent orchestrator over a [`BiometricProvider`].
///
/// Holds the provider plus the per-vault `account` key. All the lifecycle
/// decisions (availability gating, enroll / retrieve / refresh / disable)
/// live here so they are testable against a mock, independent of any real
/// OS keystore.
pub struct BiometricVault {
    provider: Box<dyn BiometricProvider>,
    account: String,
}

impl BiometricVault {
    /// Build over the platform default provider for a given vault account.
    ///
    /// `account` must be stable per vault and distinct across vaults (the
    /// app derives it from the vault path) so entries in the shared OS
    /// store never collide.
    pub fn new(account: impl Into<String>) -> Self {
        Self {
            provider: default_provider(),
            account: account.into(),
        }
    }

    /// Build over an explicit provider. Used by tests to inject the mock.
    pub fn with_provider(provider: Box<dyn BiometricProvider>, account: impl Into<String>) -> Self {
        Self {
            provider,
            account: account.into(),
        }
    }

    /// Whether this platform/session can biometrically unlock at all. The
    /// UI must gate the whole feature (setting row + lock-screen button)
    /// on this so an unsupported target never advertises it.
    pub fn is_available(&self) -> bool {
        self.provider.is_available()
    }

    /// Whether [`Self::enroll`] and [`Self::refresh`] raise an OS prompt
    /// (Windows Hello). Then they block until it is answered, and belong
    /// off the UI thread and behind something the user just asked for.
    pub fn enroll_prompts(&self) -> bool {
        self.provider.enroll_prompts()
    }

    /// Whether there is something to unlock with, looked up without a
    /// prompt. `false` after an upgrade from a format that is no longer
    /// read, which is when the app asks the user to enroll again.
    pub fn is_enrolled(&self) -> bool {
        self.provider.is_enrolled(&self.account)
    }

    /// Delete what an earlier, weaker format left for this account. Cheap,
    /// silent and safe to call at every start.
    pub fn purge_legacy(&self) -> Result<(), BioError> {
        self.provider.purge_legacy(&self.account)
    }

    /// Store `master_password` under OS protection so future launches can
    /// release it after a presence check. Overwrites any previous
    /// enrollment for this account. See [`Self::enroll_prompts`].
    pub fn enroll(&self, master_password: &str) -> Result<(), BioError> {
        if !self.is_available() {
            return Err(BioError::Unavailable);
        }
        self.provider.enroll(&self.account, master_password)
    }

    /// Raise the platform presence prompt and, on success, return the
    /// enrolled master password for feeding into `VaultStore::unlock`.
    /// `prompt` is the localized reason line shown in the OS dialog.
    /// Returns [`BioError::NotEnrolled`] when nothing is stored,
    /// [`BioError::Denied`] when the user cancels or fails verification, and
    /// [`BioError::Invalidated`] when what is stored cannot open any more;
    /// the last one also forgets it, since no retry can succeed.
    pub fn unlock_secret(&self, prompt: &str) -> Result<Zeroizing<String>, BioError> {
        if !self.is_available() {
            return Err(BioError::Unavailable);
        }
        let result = self.provider.retrieve(&self.account, prompt);
        if matches!(result, Err(BioError::Invalidated)) {
            let _ = self.provider.clear(&self.account);
        }
        result
    }

    /// Store the new secret after the master password changed. Must be
    /// called in the same flow that rotates the password, or biometric
    /// unlock breaks with a stale secret. When it fails (the user cancels
    /// the prompt it may raise), the old password is still stored: the
    /// caller then calls [`Self::disable`].
    pub fn refresh(&self, new_master_password: &str) -> Result<(), BioError> {
        if !self.is_available() {
            return Err(BioError::Unavailable);
        }
        self.provider.refresh(&self.account, new_master_password)
    }

    /// Forget the stored secret (opt-out, vault reset). Idempotent: a
    /// no-entry clear succeeds so the caller can call it unconditionally.
    pub fn disable(&self) -> Result<(), BioError> {
        self.provider.clear(&self.account)
    }
}
