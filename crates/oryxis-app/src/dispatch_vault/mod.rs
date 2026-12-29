//! `Oryxis::handle_vault`, the vault-domain router.
//!
//! The groups are the four things a vault does over its life: you get
//! in (`open`), you leave (`lock`), you let the OS keystore do the
//! typing (`biometric`), or you change the password that protects it
//! (`password`). The split follows the section banners the 760-line
//! match already carried in comments.

#![allow(clippy::result_large_err)]

// Dispatch sub-handlers, one file per arm family.
mod convert;
mod open;
mod lock;
mod biometric;
mod password;
mod repair;

use iced::Task;
use zeroize::Zeroize as _;

use crate::app::{SshMessage, VaultMessage, Message, Oryxis};
use crate::state::{VaultState, View};
use oryxis_vault::VaultError;

pub(crate) use convert::Converting;
pub(crate) use open::unlock_wait_text;
use convert::Conversion;

/// The least a new password may have, in characters: the file is open to
/// guessing by whoever copies it. Existing shorter ones keep working.
pub(crate) const MIN_PASSWORD_CHARS: usize = 10;

impl Oryxis {
    pub(crate) fn handle_vault(
        &mut self,
        message: VaultMessage,
    ) -> Task<Message> {
        match message {
            m @ (
                VaultMessage::VaultPasswordChanged(..)
                | VaultMessage::VaultTogglePasswordVisibility
                | VaultMessage::VaultSetup
                | VaultMessage::VaultSkipPassword
                | VaultMessage::VaultDestroyConfirm
                | VaultMessage::VaultDestroyInputChanged(..)
                | VaultMessage::VaultDestroy
                | VaultMessage::VaultUnlock
            ) => self.handle_vault_open(m),
            m @ (
                VaultMessage::SoftLockVault
                | VaultMessage::LockVault
                | VaultMessage::LockVaultConfirm
                | VaultMessage::CancelLockVaultConfirm
                | VaultMessage::LockVaultConfirmRememberToggled
                | VaultMessage::LockVaultConfirmProceed { .. }
            ) => self.handle_vault_lock(m),
            m @ (
                VaultMessage::ToggleBiometricUnlock
                | VaultMessage::ConfirmEnableBiometric
                | VaultMessage::BiometricUnlockRequested
                | VaultMessage::BiometricUnlockResult(..)
                | VaultMessage::BiometricEnrolled { .. }
                | VaultMessage::VaultShowPasswordFallback
                | VaultMessage::ToggleSetupBiometric
            ) => self.handle_vault_biometric(m),
            m @ (
                VaultMessage::ToggleVaultPassword
                | VaultMessage::ConfirmRemoveVaultPassword
                | VaultMessage::CancelRemoveVaultPassword
                | VaultMessage::VaultNewPasswordChanged(..)
                | VaultMessage::VaultConfirmPasswordChanged(..)
                | VaultMessage::SetVaultPassword
                | VaultMessage::OpenChangeVaultPassword
                | VaultMessage::CancelChangeVaultPassword
                | VaultMessage::VaultCurrentPasswordChanged(..)
                | VaultMessage::ConfirmChangeVaultPassword
                | VaultMessage::VaultKdfCalibrated(..)
            ) => self.handle_vault_password(m),
            m @ (
                VaultMessage::RebuildDamagedVault
                | VaultMessage::DamagedVaultRebuilt(..)
                | VaultMessage::RestartAfterVaultRebuild
                | VaultMessage::RetryVaultOpen
            ) => self.handle_vault_repair(m),
            VaultMessage::VaultConverted => self.vault_converted(),
            VaultMessage::DeletePlainCopies => self.delete_plain_copies(),
            VaultMessage::PlainCopiesDeleted(done) => self.plain_copies_deleted(done),
            VaultMessage::VaultChangedOutside { writer } => {
                tracing::info!(writer = %writer, "vault written by another process, reloading");
                // The marker names no vault (one file for the device), so
                // every open vault re-reads its rows; the reload is a
                // no-op for a locked one.
                self.on_each_open_vault(|app| {
                    app.reload_after_external_write();
                    None::<()>
                });
                Task::none()
            }
        }
    }
}

/// Phase 1 of an E1 set / change-password flow: run the Argon2id KDF
/// calibration on a blocking worker thread (it does several ~100 ms
/// hashes), then fire `VaultKdfCalibrated` so the handler applies the
/// vault mutation with the tuned parameters. A calibration that somehow
/// fails resolves to the default profile rather than blocking the flow.
fn calibrate_kdf_task(op: crate::state::VaultPwOp) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(oryxis_vault::calibrate_kdf)
                .await
                .unwrap_or(oryxis_vault::KdfParams::DEFAULT)
        },
        move |params| Message::Vault(VaultMessage::VaultKdfCalibrated(op, params)),
    )
}
