//! Master-password management from inside an unlocked vault: set one
//! on a vault that has none, change the current one, or remove it.
//!
//! Removing is destructive, so the switch arms a confirm instead of
//! acting. Setting and changing both run the Argon2id calibration
//! off-thread first and land back here as `VaultKdfCalibrated`.

use super::*;

impl Oryxis {
    pub(super) fn handle_vault_password(
        &mut self,
        message: VaultMessage,
    ) -> Task<Message> {
        match message {

            // ── Vault password management ──
            VaultMessage::ToggleVaultPassword => {
                if self.vaults.cur().vault_ui.has_user_password {
                    // Removing encryption is destructive: arm the confirm
                    // prompt instead of dropping the password on a single
                    // click. The switch stays on until the user confirms.
                    // Close the change form so the two can't stack.
                    self.vaults.cur_mut().vault_ui.confirm_remove_password = true;
                    self.vaults.cur_mut().vault_ui.change_password_open = false;
                    self.vaults.cur_mut().vault_ui.current_password.zeroize();
                    self.vaults.cur_mut().vault_ui.password_error = None;
                } else {
                    // No password yet: the switch reveals / hides the inline
                    // set-password form. Nothing is committed until the user
                    // types, confirms, and presses Set Password.
                    self.vaults.cur_mut().vault_ui.show_password_form = !self.vaults.cur_mut().vault_ui.show_password_form;
                    // Offer the biometric opt-in (password creation is the
                    // natural moment to enable the convenience layer).
                    self.vaults.cur_mut().vault_ui.setup_enable_biometric =
                        crate::biometric::setup_preticked(self.biometric_available);
                    self.vaults.cur_mut().vault_ui.new_password.zeroize();
                    self.vaults.cur_mut().vault_ui.confirm_password.zeroize();
                    self.vaults.cur_mut().vault_ui.password_error = None;
                    // Hiding the form is a cancel: abort any calibration
                    // that is still in flight (see `pending_kdf_pw`).
                    self.vaults.cur_mut().vault_ui.pending_kdf_pw = None;
                }
            }
            VaultMessage::ConfirmRemoveVaultPassword => {
                // The vault is open, so the password proves the person,
                // not the vault: an unattended session must not be enough
                // to strip its protection.
                let current = zeroize::Zeroizing::new(std::mem::take(
                    &mut self.vaults.cur_mut().vault_ui.current_password,
                ));
                if !self.current_password_checks(&current) {
                    return Task::none();
                }
                let closed = self.close_for_conversion();
                return Task::batch([closed, self.convert_vault(Conversion::NoPassword, Default::default())]);
            }
            VaultMessage::CancelRemoveVaultPassword => {
                self.vaults.cur_mut().vault_ui.confirm_remove_password = false;
                self.vaults.cur_mut().vault_ui.current_password.zeroize();
                self.vaults.cur_mut().vault_ui.password_error = None;
            }
            VaultMessage::VaultNewPasswordChanged(pw) => {
                self.vaults.cur_mut().vault_ui.new_password = pw.into_inner();
            }
            VaultMessage::VaultConfirmPasswordChanged(pw) => {
                self.vaults.cur_mut().vault_ui.confirm_password = pw.into_inner();
            }
            VaultMessage::SetVaultPassword => {
                if self.vaults.cur().vault_ui.new_password.chars().count() < MIN_PASSWORD_CHARS {
                    self.vaults.cur_mut().vault_ui.password_error =
                        Some(crate::i18n::t("password_too_short").to_string());
                    return Task::none();
                }
                // Both fields are hidden, so a typo would otherwise be
                // invisible until the next unlock (when it's too late).
                if self.vaults.cur().vault_ui.new_password != self.vaults.cur().vault_ui.confirm_password {
                    self.vaults.cur_mut().vault_ui.password_error =
                        Some(crate::i18n::t("passwords_do_not_match").to_string());
                    return Task::none();
                }
                // Phase 1 (E1): calibrate off-thread, apply on callback.
                if self.vaults.cur().vault_ui.calibrating {
                    return Task::none();
                }
                self.vaults.cur_mut().vault_ui.calibrating = true;
                self.vaults.cur_mut().vault_ui.password_error = None;
                self.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(self.vaults.cur_mut().vault_ui.new_password.clone());
                return calibrate_kdf_task(crate::state::VaultPwOp::SetUser);
            }
            VaultMessage::OpenChangeVaultPassword => {
                // Reveal the change form; start from a clean slate so a
                // stale value from a previous open can't leak in. Dismiss
                // any armed remove-confirm so the two can't stack.
                self.vaults.cur_mut().vault_ui.change_password_open = true;
                self.vaults.cur_mut().vault_ui.confirm_remove_password = false;
                self.vaults.cur_mut().vault_ui.current_password.zeroize();
                self.vaults.cur_mut().vault_ui.new_password.zeroize();
                self.vaults.cur_mut().vault_ui.confirm_password.zeroize();
                self.vaults.cur_mut().vault_ui.password_error = None;
            }
            VaultMessage::CancelChangeVaultPassword => {
                self.vaults.cur_mut().vault_ui.change_password_open = false;
                self.vaults.cur_mut().vault_ui.current_password.zeroize();
                self.vaults.cur_mut().vault_ui.new_password.zeroize();
                self.vaults.cur_mut().vault_ui.confirm_password.zeroize();
                self.vaults.cur_mut().vault_ui.password_error = None;
                // Cancel during the ~1s calibration: dropping the snapshot
                // aborts the pending apply, so the rotation can't land after
                // the user backed out.
                self.vaults.cur_mut().vault_ui.pending_kdf_pw = None;
            }
            VaultMessage::VaultCurrentPasswordChanged(pw) => {
                self.vaults.cur_mut().vault_ui.current_password = pw.into_inner();
            }
            VaultMessage::ConfirmChangeVaultPassword => {
                if self.vaults.cur().vault_ui.new_password.chars().count() < MIN_PASSWORD_CHARS {
                    self.vaults.cur_mut().vault_ui.password_error =
                        Some(crate::i18n::t("password_too_short").to_string());
                    return Task::none();
                }
                if self.vaults.cur().vault_ui.new_password != self.vaults.cur().vault_ui.confirm_password {
                    self.vaults.cur_mut().vault_ui.password_error =
                        Some(crate::i18n::t("passwords_do_not_match").to_string());
                    return Task::none();
                }
                if self.vaults.cur().vault_ui.calibrating {
                    return Task::none();
                }
                // Verify the current password BEFORE the (slow) calibration:
                // no reason to calibrate for a change that will be rejected.
                // The vault is already unlocked, so this guards against
                // someone changing the password at an unattended session and
                // against a typo silently rotating to an unknown key.
                let current = zeroize::Zeroizing::new(self.vaults.cur().vault_ui.current_password.clone());
                if !self.current_password_checks(&current) {
                    return Task::none();
                }
                // Phase 1 (E1): current verified, calibrate off-thread.
                self.vaults.cur_mut().vault_ui.calibrating = true;
                self.vaults.cur_mut().vault_ui.password_error = None;
                self.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(self.vaults.cur_mut().vault_ui.new_password.clone());
                return calibrate_kdf_task(crate::state::VaultPwOp::Change);
            }
            VaultMessage::VaultKdfCalibrated(op, params) => {
                // Phase 2 (E1): apply the pending set / change-password with
                // the tuned KDF params. It replaces the vault's file, so it
                // goes to a worker (`convert`).
                self.vaults.cur_mut().vault_ui.calibrating = false;
                // The password to apply is the snapshot taken when the user
                // confirmed, never the live buffers (they may have been
                // edited or cleared during the calibration). A missing
                // snapshot means the flow was cancelled: discard the result.
                let Some(pw) = self.vaults.cur_mut().vault_ui.pending_kdf_pw.take().map(zeroize::Zeroizing::new) else {
                    return Task::none();
                };
                let conversion = match op {
                    // Nothing is open yet, so there is nothing to close.
                    crate::state::VaultPwOp::FirstSetup => {
                        return self.convert_vault(Conversion::FirstPassword(params), pw);
                    }
                    crate::state::VaultPwOp::SetUser => Conversion::NewPassword(params),
                    crate::state::VaultPwOp::Change => Conversion::ChangedPassword(params),
                };
                let closed = self.close_for_conversion();
                return Task::batch([closed, self.convert_vault(conversion, pw)]);
            }
            // The parent routed us here, so anything else is a
            // grouping mistake, not a runtime case.
            m => return crate::dispatch::unrouted(m),
        }
        Task::none()
    }
    /// Whether `typed` is the acting vault's password; the form says so
    /// when it is not.
    pub(super) fn current_password_checks(&mut self, typed: &str) -> bool {
        let checked = match &self.vaults.cur().store {
            Some(vault) => vault.verify_password(typed),
            None => return false,
        };
        let error = match checked {
            Ok(true) => return true,
            Ok(false) => crate::i18n::t("current_password_incorrect").to_string(),
            Err(e) => e.to_string(),
        };
        self.vaults.cur_mut().vault_ui.password_error = Some(error);
        false
    }
}
