//! Vault access UI state: the lock screen, master-password setup, and the
//! destroy-confirm flag. Grouped off the `Oryxis` god-struct as part of the
//! modules-by-feature direction (field grouping only).
//!
//! Note: the live `VaultStore` handle stays at `Oryxis::vault`; only the
//! transient unlock/setup UI lives here. The struct is named `VaultUi` to
//! avoid colliding with that `vault` field.

use super::VaultState;

/// Which set / change-password operation is pending behind an off-thread
/// Argon2id calibration (E1). Carried through `VaultKdfCalibrated` so the
/// second phase applies the right vault mutation with the tuned params.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultPwOp {
    /// First-ever master password (onboarding / Settings set-password
    /// form): `VaultStore::set_master_password_with_params`.
    FirstSetup,
    /// Add a password to a passwordless vault (Settings set-password
    /// form once a vault exists): `set_user_password_with_params`.
    SetUser,
    /// Change an existing master password (current already verified):
    /// `set_user_password_with_params`.
    Change,
}

/// The boot error screen's repair of a damaged vault file (issue #250).
#[derive(Debug, Clone, Default)]
pub(crate) enum VaultRebuild {
    #[default]
    Idle,
    /// The copy runs on a blocking worker; the button is disabled.
    Running,
    /// The rebuilt file is in place. `restart_failed` is set when
    /// `relaunch_self` could not spawn the replacement process.
    Done { report: oryxis_vault::RebuildReport, restart_failed: bool },
    /// The new file could not be written; the damaged one is as it was.
    Failed(String),
}

/// Lock screen + master-password setup + destroy-confirm UI state.
#[derive(Debug, Clone, Default)]
pub(crate) struct VaultUi {
    /// Loading / NeedSetup / Locked / Unlocked.
    pub(crate) state: VaultState,
    /// Why the boot left `state` at `Loading`: the text of the error
    /// `VaultStore::open_boot` returned, shown on the error screen
    /// beside the vault path and the debug-log path. `None` once the
    /// vault opened (the state moved on) and on a boot that never
    /// tried.
    pub(crate) open_error: Option<String>,
    /// The open failed because SQLite could only open the file
    /// read-only (`VaultError::ReadOnly`): the error screen swaps its
    /// generic hint for the one that says what to check. The owner's
    /// call (2026-10-12): a vault this user cannot write to is REFUSED,
    /// with the reason, never opened read-only (nothing changed would
    /// be saved, and the pre-0.20 opens did exactly that in silence).
    pub(crate) open_read_only: bool,
    /// The open failed on a damaged file (`VaultError::Corrupt`): the
    /// error screen offers the rebuild (`oryxis_vault::rebuild_vault`).
    pub(crate) open_corrupt: bool,
    /// The vault file or its key file is not there, or they do not belong
    /// together. The error screen says to put the file back and offers
    /// another try, nothing that would replace either.
    pub(crate) open_files_lost: bool,
    /// Another process is converting or deleting the file: the open is
    /// tried again until it is done.
    pub(crate) open_busy: bool,
    /// Where that rebuild stands.
    pub(crate) rebuild: VaultRebuild,
    /// Password typed on the lock / setup screen.
    /// Emptied with `zeroize()`, like the three fields of the password
    /// form below: `String::clear` leaves the whole password in the buffer.
    pub(crate) password_input: String,
    /// Whether the lock-screen password is shown as plain text.
    pub(crate) password_visible: bool,
    /// Error shown on the lock / setup screen.
    pub(crate) error: Option<String>,
    /// Whether a master password is set (vs the empty-password vault).
    pub(crate) has_user_password: bool,
    /// When no master password is set yet, whether the inline set-password
    /// form is revealed. Flipped by the header switch so the toggle has a
    /// visible effect before a password exists; ignored once one is set.
    pub(crate) show_password_form: bool,
    /// Two-step confirm latch for removing the master password. Toggling
    /// the switch off (or the removal path) arms this; the destructive
    /// action only runs once the user confirms, so an accidental flip
    /// doesn't silently drop encryption.
    pub(crate) confirm_remove_password: bool,
    /// Two-step confirm latch for the manual lock. Lock Vault tears down
    /// every live SSH session and tab, so the button asks first; an
    /// accidental click must not sever all open connections. Armed by
    /// `LockVaultConfirm`, cleared by `CancelLockVaultConfirm` and by
    /// either lock path.
    pub(crate) lock_confirm: bool,
    /// The confirm dialog's "always use the selected option" opt-in.
    /// Reset every time the dialog arms (a stale check would turn a
    /// one-off choice into a standing one); when checked, the chosen
    /// button persists itself as the `manual_lock_action` setting.
    pub(crate) lock_confirm_remember: bool,
    /// Whether the "change master password" form is open (only meaningful
    /// once a password is set). Reuses `new_password` / `confirm_password`
    /// for the new value and adds `current_password` for verification.
    pub(crate) change_password_open: bool,
    /// Current master password typed in the change-password form, checked
    /// against the vault before the rotation runs.
    pub(crate) current_password: String,
    /// New master password (Settings > Security).
    pub(crate) new_password: String,
    /// Confirm new master password (Settings > Security).
    pub(crate) confirm_password: String,
    /// Inline error on the master-password change form.
    pub(crate) password_error: Option<String>,
    /// Two-step confirm latch for the destroy-vault action.
    pub(crate) destroy_confirm: bool,
    /// What the user typed to prove they mean to destroy the vault (the
    /// word, or the vault's name).
    pub(crate) destroy_input: String,
    /// Wrong passwords in a row on the lock screen, in memory only.
    pub(crate) failed_unlocks: u32,
    /// While in the future, the lock screen refuses another try
    /// ([`unlock_delay`]).
    pub(crate) retry_at: Option<std::time::Instant>,
    /// Lock screen: the user asked for the typed-password form even though
    /// biometric unlock is offered (biometric-first layout). Also flipped
    /// on automatically when the OS prompt fails or is cancelled, so the
    /// user is never stuck without an input. Reset on every lock and on a
    /// successful unlock, so the next lock screen leads with biometrics.
    pub(crate) password_fallback: bool,
    /// The vault has a password and its file is still not encrypted, and
    /// why. Drawn over every screen of the open vault; the next unlock
    /// tries again.
    pub(crate) not_sealed: Option<String>,
    /// What the biometric opt-in in Settings waits for: the password, asked
    /// again (the app does not keep it).
    pub(crate) biometric_ask: bool,
    /// Set-password forms (Settings and the onboarding final slide):
    /// whether the "also enable biometric unlock" opt-in is checked.
    /// Seeded when the form opens / at boot (`biometric::setup_preticked`),
    /// so the convenience layer is offered at password-creation time (the
    /// market-standard moment) without another trip to Settings.
    pub(crate) setup_enable_biometric: bool,
    /// E1: a set / change-password flow is calibrating the Argon2id KDF
    /// off the UI thread. Drives the "Calibrating encryption..." spinner
    /// and disables the submit button so the user can't fire it twice
    /// while the worker runs.
    pub(crate) calibrating: bool,
    /// E1: the new password snapshotted at the moment the user confirmed,
    /// applied when `VaultKdfCalibrated` lands. The apply phase must never
    /// read the live form buffers: they stay editable during the ~1s
    /// calibration, and Cancel clears them, so reading them late would
    /// rotate the vault key to whatever the buffer holds by then (a
    /// cleared buffer would rotate to the empty-string key). A cancel path
    /// drops this snapshot instead, which aborts the pending apply.
    pub(crate) pending_kdf_pw: Option<String>,
}

impl VaultUi {
    /// Overwrite every password a lock screen or password form holds.
    pub(crate) fn wipe_passwords(&mut self) {
        use zeroize::Zeroize as _;
        self.password_input.zeroize();
        self.password_visible = false;
        self.current_password.zeroize();
        self.new_password.zeroize();
        self.confirm_password.zeroize();
        if let Some(mut pw) = self.pending_kdf_pw.take() {
            pw.zeroize();
        }
    }

    /// A wrong password on the lock screen: count it, and past the free
    /// tries make the next one wait.
    pub(crate) fn unlock_missed(&mut self, now: std::time::Instant) {
        self.failed_unlocks = self.failed_unlocks.saturating_add(1);
        self.retry_at = unlock_delay(self.failed_unlocks).map(|d| now + d);
    }

    /// How long the lock screen still refuses a try, `None` when it takes
    /// one.
    pub(crate) fn unlock_wait(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        self.retry_at.map(|at| at.saturating_duration_since(now)).filter(|d| !d.is_zero())
    }
}

/// The pause after the `misses`-th wrong password in a row: none for the
/// first four, then 5 s doubling up to five minutes.
pub(crate) fn unlock_delay(misses: u32) -> Option<std::time::Duration> {
    let over = misses.checked_sub(5)?;
    let secs = 5u64.saturating_mul(1 << over.min(10)).min(300);
    Some(std::time::Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::unlock_delay;

    /// Free for a slip, slower with every further guess, never for ever.
    #[test]
    fn the_pause_grows_from_the_fifth_miss() {
        let secs = |n| unlock_delay(n).map(|d| d.as_secs());
        assert_eq!((0..=8).map(secs).collect::<Vec<_>>(), [
            None, None, None, None, None, Some(5), Some(10), Some(20), Some(40)
        ]);
        assert_eq!(secs(11), Some(300));
        assert_eq!(secs(u32::MAX), Some(300));
    }
}
