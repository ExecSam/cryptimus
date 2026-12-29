//! Vault lock / unlock / setup, master-password management, biometric
//! unlock and KDF calibration, wrapped by [`crate::messages::Message::Vault`].

#[derive(Debug, Clone)]
pub enum VaultMessage {
    VaultPasswordChanged(super::Redacted),
    VaultTogglePasswordVisibility,
    VaultUnlock,
    VaultSetup,
    VaultSkipPassword,
    VaultDestroyConfirm,
    /// What the user types to prove they mean the destruction.
    VaultDestroyInputChanged(String),
    VaultDestroy,
    /// Settings toggle: opt in / out of biometric (OS-keystore) unlock.
    /// Turning it on asks for the password (`ConfirmEnableBiometric`);
    /// turning it off forgets the stored one.
    ToggleBiometricUnlock,
    /// Lock-screen button: raise the OS presence prompt and, on success,
    /// unlock with the released master password. The retrieval runs off
    /// the UI thread (it blocks on the OS prompt) and returns via
    /// `BiometricUnlockResult`.
    BiometricUnlockRequested,
    /// Result of the off-thread biometric retrieval: the master password to
    /// unlock with, or why there is none.
    BiometricUnlockResult(Result<super::Redacted, oryxis_biometric::BioError>),
    /// The off-thread enrollment ended. `refresh` is the one a password
    /// change makes for an unlock that was already on.
    BiometricEnrolled { refresh: bool, result: Result<(), oryxis_biometric::BioError> },
    /// Lock-screen link on the biometric-first layout: reveal the typed
    /// master-password form (biometrics stay one click away).
    VaultShowPasswordFallback,
    /// Set-password forms: flip the "also enable biometric unlock" opt-in.
    ToggleSetupBiometric,
    /// Arm the manual-lock confirmation dialog. `LockVault` tears every
    /// live session and tab down, so the button asks first (an accidental
    /// click would sever all open connections); the dialog's Sleep / Lock
    /// buttons then commit through `LockVaultConfirmProceed`. When the
    /// user saved a standing choice (`manual_lock_action` = sleep / lock),
    /// this skips the dialog and commits that choice directly.
    LockVaultConfirm,
    /// Dismiss the manual-lock confirmation dialog without locking.
    CancelLockVaultConfirm,
    /// Flip the confirm dialog's "always use the selected option" opt-in.
    LockVaultConfirmRememberToggled,
    /// Commit the confirm dialog's choice: soft lock (`sleep`) or full
    /// teardown. Persists the choice as `manual_lock_action` first when
    /// the remember opt-in is checked, then dispatches `SoftLockVault` /
    /// `LockVault`.
    LockVaultConfirmProceed { sleep: bool },
    /// Commit the manual lock after the confirm dialog: full teardown of
    /// sessions, tabs and secrets. Reached only through the confirm flow
    /// (the trigger sites arm `LockVaultConfirm` instead).
    LockVault,
    /// Soft lock: zeroize the vault key and show the lock screen but keep
    /// live SSH sessions and tabs (unlike the manual `LockVault`, which
    /// tears sessions down). Fired by the idle auto-lock timer and by the
    /// confirm dialog's Sleep button.
    SoftLockVault,
    ToggleVaultPassword,
    /// Commit the master-password removal after the confirm prompt.
    ConfirmRemoveVaultPassword,
    /// Dismiss the remove-password confirm prompt without removing.
    CancelRemoveVaultPassword,
    VaultNewPasswordChanged(super::Redacted),
    VaultConfirmPasswordChanged(super::Redacted),
    SetVaultPassword,
    /// Open / close the change-master-password form.
    OpenChangeVaultPassword,
    CancelChangeVaultPassword,
    /// Current-password field of the change-password form.
    VaultCurrentPasswordChanged(super::Redacted),
    /// Verify the current password and rotate to the new one.
    ConfirmChangeVaultPassword,
    /// E1: Argon2id calibration finished off-thread; apply the pending
    /// set / change-password operation with the tuned parameters.
    VaultKdfCalibrated(crate::state::VaultPwOp, oryxis_vault::KdfParams),
    /// The worker converting the vault's file is done; its answer waits in
    /// `OpenVault::converting`.
    VaultConverted,
    /// The open-failed screen's "Try again", once the user put a missing
    /// file back.
    RetryVaultOpen,
    /// The password typed to turn on biometric unlock in Settings.
    ConfirmEnableBiometric,
    /// Delete the unencrypted copies an old rebuild left beside the vault.
    DeletePlainCopies,
    PlainCopiesDeleted(Result<usize, String>),
    /// Another process wrote the vault file (the MCP server pinning a
    /// host key, creating or editing a host) and bumped the change
    /// marker; `writer` names it. The in-memory entity lists are
    /// re-read while the vault is unlocked.
    VaultChangedOutside { writer: String },
    /// The boot error screen's repair: rebuild a damaged vault file
    /// (`oryxis_vault::rebuild_vault`) on a blocking worker.
    RebuildDamagedVault,
    /// The rebuild ended: what it kept, or why it could not write.
    DamagedVaultRebuilt(Result<oryxis_vault::RebuildReport, String>),
    /// Restart into the rebuilt vault (`relaunch_self`).
    RestartAfterVaultRebuild,
}
