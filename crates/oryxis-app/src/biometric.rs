//! App-side glue for local biometric unlock (see the `oryxis-biometric`
//! crate). This module owns the mapping from "the currently open vault" to
//! a per-vault [`BiometricVault`], plus the stable account id the OS
//! keystore is keyed on.
//!
//! The lifecycle (enroll on opt-in, refresh on rotation, disable on
//! opt-out or password removal, retrieve on the lock screen) is driven
//! from `dispatch_vault/`; the crate's own orchestrator holds the
//! platform-independent logic and is unit-tested there.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use iced::Task;
use oryxis_biometric::{BioError, BiometricVault};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::app::{Message, Oryxis, VaultMessage};
use crate::state::VaultState;

/// Derive the OS-keystore account id for a vault from its database path.
///
/// A SHA-256 of the canonical path keeps the id stable across app updates
/// (a non-cryptographic `Hash` is not guaranteed stable across builds, so
/// it would silently orphan the stored secret after an upgrade) while
/// keeping the raw path (which contains the user's home directory) out of
/// the credential label. The `bio1:` prefix namespaces the scheme so a
/// future format change can coexist.
fn account_for(vault_path: &str) -> String {
    let digest = Sha256::digest(vault_path.as_bytes());
    // 16 bytes of the digest is ample to avoid collisions across a user's
    // handful of vaults while staying short in the credential store.
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("bio1:{hex}")
}

/// Platform-named label for the lock-screen unlock button. "Biometric" is
/// only accurate on Windows/macOS; on Linux the backend is the login
/// keyring, so the label says what actually happens (honest UX, same
/// rationale as the Telnet cleartext note).
pub(crate) fn bio_unlock_label() -> &'static str {
    if cfg!(target_os = "windows") {
        crate::i18n::t("biometric_unlock_windows")
    } else if cfg!(target_os = "macos") {
        crate::i18n::t("biometric_unlock_macos")
    } else {
        crate::i18n::t("biometric_unlock_linux")
    }
}

/// Platform-named title for the Settings toggle row.
pub(crate) fn bio_setting_label() -> &'static str {
    if cfg!(target_os = "windows") {
        crate::i18n::t("biometric_setting_windows")
    } else if cfg!(target_os = "macos") {
        crate::i18n::t("biometric_setting_macos")
    } else {
        crate::i18n::t("biometric_setting_linux")
    }
}

/// Platform-named label for the "also enable ... unlock" opt-in shown on
/// the set-password forms (Settings and the onboarding final slide).
pub(crate) fn bio_setup_label() -> &'static str {
    if cfg!(target_os = "windows") {
        crate::i18n::t("setup_biometric_windows")
    } else if cfg!(target_os = "macos") {
        crate::i18n::t("setup_biometric_macos")
    } else {
        crate::i18n::t("setup_biometric_linux")
    }
}

/// Whether the set-password forms show that opt-in already ticked. Only
/// where the operating system itself holds the secret back until the user
/// passes its check (Windows Hello). On macOS that check is this app's own,
/// and on Linux there is none, so there it takes the user's explicit choice.
pub(crate) fn setup_preticked(available: bool) -> bool {
    available && cfg!(target_os = "windows")
}

/// The line under that opt-in: what ticking it costs, on every platform.
pub(crate) fn bio_setup_note() -> &'static str {
    if cfg!(target_os = "windows") {
        crate::i18n::t("setup_biometric_note_windows")
    } else if cfg!(target_os = "macos") {
        crate::i18n::t("setup_biometric_note_macos")
    } else {
        crate::i18n::t("setup_biometric_note_linux")
    }
}

/// The paragraph under the Settings toggle: what protects the password.
pub(crate) fn bio_setting_desc() -> &'static str {
    if cfg!(target_os = "windows") {
        crate::i18n::t("biometric_desc_windows")
    } else if cfg!(target_os = "macos") {
        crate::i18n::t("biometric_desc_macos")
    } else {
        crate::i18n::t("biometric_desc_linux")
    }
}

/// The line under the lock screen's title. Linux checks nobody, so it must
/// not read "confirm it's you".
pub(crate) fn bio_unlock_subtitle() -> &'static str {
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        crate::i18n::t("biometric_unlock_subtitle")
    } else {
        crate::i18n::t("biometric_unlock_subtitle_linux")
    }
}

/// Platform glyph for the unlock affordance: a fingerprint where the
/// backend is an OS presence check, a key where it is the login keyring.
pub(crate) fn bio_icon<'a>() -> iced::widget::Text<'a> {
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        iced_fonts::lucide::fingerprint()
    } else {
        iced_fonts::lucide::key_round()
    }
}

/// Forget the biometric secret stored for the vault file at `vault_path`
/// (a vault being deleted). Idempotent; a backend error is logged.
pub(crate) fn forget_account_of(vault_path: &Path) {
    let bv = BiometricVault::new(account_for(&vault_path.to_string_lossy()));
    if let Err(e) = bv.disable() {
        tracing::warn!("biometric disable failed: {e}");
    }
}

/// Delete what an older version stored for the vault file at `vault_path`.
/// On Windows that was the master password itself, readable by every
/// process of the user, so it goes at the start and not at the next unlock.
pub(crate) fn purge_legacy_of(vault_path: &Path) {
    let bv = BiometricVault::new(account_for(&vault_path.to_string_lossy()));
    if let Err(e) = bv.purge_legacy() {
        tracing::warn!("an old biometric entry was not deleted: {e}");
    }
}

/// Whether the lock screen of the vault at `vault_path` may lead with
/// biometrics: the user opted in and there is something to unlock with. The
/// second fails after an upgrade from the retired format; the opt-in is
/// then switched off, with a word to the user, once the vault is open
/// ([`Oryxis::biometric_after_unlock`]).
pub(crate) fn opt_in_stands(vault_path: &Path, opted_in: bool, available: bool) -> bool {
    // An unavailable backend (Hello over a remote session) says nothing
    // about the enrollment, and the button is not offered anyway.
    opted_in && (!available || BiometricVault::new(account_for(&vault_path.to_string_lossy())).is_enrolled())
}

/// One OS prompt at a time: Enter held on the lock screen, or a second
/// click, must not queue a stack of them.
static PROMPT_OPEN: AtomicBool = AtomicBool::new(false);

/// Held by the worker for as long as its prompt is up.
pub(crate) struct PromptSlot(());

impl PromptSlot {
    pub(crate) fn take() -> Option<Self> {
        (!PROMPT_OPEN.swap(true, Ordering::AcqRel)).then_some(Self(()))
    }
}

impl Drop for PromptSlot {
    fn drop(&mut self) {
        PROMPT_OPEN.store(false, Ordering::Release);
    }
}

impl Oryxis {
    /// Build a [`BiometricVault`] bound to the open vault's account, or
    /// `None` when no vault is open. Cheap to construct (it only wraps the
    /// platform provider), so callers make one per operation rather than
    /// caching it.
    pub(crate) fn biometric_vault(&self) -> Option<BiometricVault> {
        let path = self.vaults.cur().store.as_ref()?.db_path().to_string_lossy().to_string();
        Some(BiometricVault::new(account_for(&path)))
    }

    /// Whether the biometric-unlock affordance should be offered at all:
    /// the platform supports it, the user opted in, and the vault actually
    /// has a master password to store (a passwordless vault has nothing to
    /// gate).
    pub(crate) fn biometric_unlock_offered(&self) -> bool {
        self.vaults.cur().prefs.biometric_unlock_enabled
            && self.biometric_available
            && self.vaults.cur().vault_ui.has_user_password
    }

    /// Biometric upkeep once the vault is open, `master_password` being what
    /// opened it. Where storing it is silent the copy is renewed, so it
    /// heals after a rotation made elsewhere. Where storing it prompts
    /// (Windows Hello) nothing is stored behind the user's back: an opt-in
    /// with nothing behind it, which is what an upgrade from the retired
    /// format or a reset of Hello leaves, is switched off and said.
    ///
    /// Runs after `finish_vault_open`, which reads the opt-in of this vault.
    pub(crate) fn biometric_after_unlock(&mut self, master_password: &str) {
        if !self.biometric_unlock_enabled_and_available() {
            return;
        }
        let Some(bv) = self.biometric_vault() else {
            return;
        };
        if !bv.enroll_prompts() {
            if let Err(e) = bv.enroll(master_password) {
                tracing::warn!("biometric re-enroll failed: {e}");
            }
        } else if !bv.is_enrolled() {
            self.biometric_switch_off();
            self.set_toast_secs(crate::i18n::t("biometric_needs_setup").to_string(), 12);
        }
    }

    /// The opt-in goes off, here and in the vault's settings.
    pub(crate) fn biometric_switch_off(&mut self) {
        self.vaults.cur_mut().prefs.biometric_unlock_enabled = false;
        self.persist_setting("biometric_unlock_enabled", "false");
    }

    /// Store `master_password` for this vault off the UI thread (it can
    /// raise the OS prompt) and come back as `BiometricEnrolled`.
    /// `refresh`: the password changed under an unlock that is already on.
    pub(crate) fn biometric_enroll_task(&self, master_password: &str, refresh: bool) -> Task<Message> {
        let done = move |result| Message::Vault(VaultMessage::BiometricEnrolled { refresh, result });
        let refused = |why: &str| Task::done(done(Err(BioError::Backend(why.into()))));
        let Some(bv) = self.biometric_vault() else {
            return refused("no vault open");
        };
        let Some(slot) = PromptSlot::take() else {
            return refused("another prompt is open");
        };
        let password = Zeroizing::new(master_password.to_owned());
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    if refresh { bv.refresh(&password) } else { bv.enroll(&password) }
                })
                .await
                .unwrap_or_else(|e| Err(BioError::Backend(e.to_string())))
            },
            done,
        )
    }

    /// The enrollment started by [`Self::biometric_enroll_task`] ended.
    pub(crate) fn biometric_enrolled(&mut self, refresh: bool, result: Result<(), BioError>) -> Task<Message> {
        // Locked, or left without a password, while the prompt was up: what
        // was stored answers a question nobody asks any more.
        let ui = &self.vaults.cur().vault_ui;
        if ui.state != VaultState::Unlocked || !ui.has_user_password {
            self.biometric_forget();
            return Task::none();
        }
        match (result, refresh) {
            (Ok(()), false) => {
                self.vaults.cur_mut().prefs.biometric_unlock_enabled = true;
                self.persist_setting("biometric_unlock_enabled", "true");
                Task::none()
            }
            (Ok(()), true) => Task::none(),
            // The store refused, or the user cancelled. The opt-in stays
            // off; the unlock-failed line would send the user to a password
            // field that is not on screen.
            (Err(e), false) => {
                tracing::warn!("biometric enroll failed: {e}");
                self.show_toast(crate::i18n::t("biometric_enroll_failed").to_string())
            }
            // The entry still holds the password from before the change.
            (Err(e), true) => {
                tracing::warn!("biometric refresh failed: {e}");
                self.biometric_forget();
                self.biometric_switch_off();
                self.show_toast_secs(crate::i18n::t("biometric_refresh_failed").to_string(), 12)
            }
        }
    }

    /// Enroll from the set-password forms (Settings / onboarding) when the
    /// "also enable biometric unlock" opt-in was checked. Called with the
    /// freshly-set master password, before the form buffers are cleared.
    /// Failure is non-fatal: the password itself is already committed, so
    /// it ends in a toast with the setting off. `None` when the opt-in
    /// doesn't apply.
    pub(crate) fn biometric_setup_enroll(&self, master_password: &str) -> Option<Task<Message>> {
        (self.vaults.cur().vault_ui.setup_enable_biometric && self.biometric_available)
            .then(|| self.biometric_enroll_task(master_password, false))
    }

    /// Carry a password change over to the stored secret; nothing to do
    /// when biometric unlock is off. When it is on and the platform cannot
    /// serve it now, the stored secret is the old password: forget it.
    pub(crate) fn biometric_password_changed(&mut self, master_password: &str) -> Task<Message> {
        if !self.vaults.cur().prefs.biometric_unlock_enabled {
            return Task::none();
        }
        if !self.biometric_available {
            self.biometric_forget();
            self.biometric_switch_off();
            return Task::none();
        }
        self.biometric_enroll_task(master_password, true)
    }

    /// Forget any stored secret for the open vault. Idempotent; used when
    /// the user opts out or removes the vault password.
    pub(crate) fn biometric_forget(&self) {
        if let Some(bv) = self.biometric_vault()
            && let Err(e) = bv.disable()
        {
            tracing::warn!("biometric disable failed: {e}");
        }
    }

    /// The setting is on and the platform can service it. Distinct from
    /// [`Self::biometric_unlock_offered`] in that it does not require a
    /// user password (the caller has already established one when
    /// enrolling).
    fn biometric_unlock_enabled_and_available(&self) -> bool {
        self.vaults.cur().prefs.biometric_unlock_enabled && self.biometric_available
    }
}

#[cfg(test)]
mod tests {
    use super::{account_for, opt_in_stands, setup_preticked, PromptSlot};

    #[test]
    fn account_is_stable_and_path_specific() {
        // Same path -> same id (stable across calls / builds via SHA-256).
        assert_eq!(account_for("/home/u/.oryxis/vault.db"), account_for("/home/u/.oryxis/vault.db"));
        // Different vaults -> different ids (no cross-vault secret bleed).
        assert_ne!(
            account_for("/home/u/.oryxis/vault.db"),
            account_for("/home/u/.oryxis/work.db")
        );
        // The raw path never appears in the id (only its digest).
        assert!(!account_for("/home/u/.oryxis/vault.db").contains("/home/u"));
    }

    #[test]
    fn the_opt_in_is_ticked_only_where_the_system_checks_the_user() {
        assert_eq!(setup_preticked(true), cfg!(target_os = "windows"));
        assert!(!setup_preticked(false));
    }

    #[test]
    fn an_opt_in_with_nothing_stored_does_not_reach_the_lock_screen() {
        // A path no vault has: the look-up touches nothing and never prompts.
        let nowhere = std::path::Path::new("no-such-dir/no-such-vault.db");
        assert!(!opt_in_stands(nowhere, false, true));
        if cfg!(target_os = "windows") {
            assert!(!opt_in_stands(nowhere, true, true));
            // Hello out of reach for now: the opt-in is left alone.
            assert!(opt_in_stands(nowhere, true, false));
        }
    }

    #[test]
    fn only_one_prompt_at_a_time() {
        let first = PromptSlot::take().expect("free");
        assert!(PromptSlot::take().is_none());
        drop(first);
        assert!(PromptSlot::take().is_some());
    }
}
