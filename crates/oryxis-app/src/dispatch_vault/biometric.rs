//! Biometric (OS-keystore) unlock: the settings opt-in that enrolls
//! the master password, the lock-screen prompt, and the fallback to
//! the typed form when the OS says no.
//!
//! The retrieval blocks on the OS presence sheet, so it runs off the
//! UI thread and returns as `BiometricUnlockResult`, which hands the
//! released password to the ordinary unlock path. On Windows storing it
//! prompts as well, so that is off the UI thread too (`BiometricEnrolled`).

use oryxis_biometric::BioError;

use super::*;

impl Oryxis {
    pub(super) fn handle_vault_biometric(
        &mut self,
        message: VaultMessage,
    ) -> Task<Message> {
        match message {

            // ── Biometric (OS-keystore) unlock ──
            VaultMessage::ToggleBiometricUnlock => {
                if self.vaults.cur().prefs.biometric_unlock_enabled {
                    // Opt out: forget the stored secret unconditionally, then
                    // flip the setting off and persist.
                    self.biometric_forget();
                    self.biometric_switch_off();
                } else {
                    // Opt in: needs an available backend and the password,
                    // which the app does not keep, so the row asks for it.
                    if !self.biometric_available {
                        tracing::warn!("biometric opt-in refused: backend unavailable");
                        return self.show_toast(
                            crate::i18n::t("biometric_enroll_failed").to_string(),
                        );
                    }
                    let ui = &mut self.vaults.cur_mut().vault_ui;
                    ui.biometric_ask = !ui.biometric_ask;
                    ui.current_password.zeroize();
                    ui.password_error = None;
                }
            }
            VaultMessage::ConfirmEnableBiometric => {
                if !self.vaults.cur().vault_ui.biometric_ask {
                    return Task::none();
                }
                let typed = zeroize::Zeroizing::new(std::mem::take(
                    &mut self.vaults.cur_mut().vault_ui.current_password,
                ));
                if !self.current_password_checks(&typed) {
                    return Task::none();
                }
                let ui = &mut self.vaults.cur_mut().vault_ui;
                ui.biometric_ask = false;
                ui.password_error = None;
                // The setting turns on only if the store accepts it
                // (`BiometricEnrolled`).
                return self.biometric_enroll_task(&typed, false);
            }
            VaultMessage::BiometricEnrolled { refresh, result } => {
                return self.biometric_enrolled(refresh, result);
            }
            VaultMessage::BiometricUnlockRequested => {
                if self.vaults.cur().vault_ui.state != VaultState::Locked {
                    return Task::none();
                }
                let Some(bv) = self.biometric_vault() else {
                    return Task::none();
                };
                let Some(slot) = crate::biometric::PromptSlot::take() else {
                    return Task::none();
                };
                // Localized reason line for the OS prompt (Touch ID sheet /
                // Hello dialog); captured before the move into the worker.
                let prompt = crate::i18n::t("biometric_unlock").to_string();
                // The retrieval blocks on the OS presence prompt, so run it
                // off the UI thread and route the outcome back as a message.
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let _slot = slot;
                            bv.unlock_secret(&prompt)
                        })
                        .await
                        .unwrap_or_else(|e| Err(BioError::Backend(e.to_string())))
                    },
                    |v| Message::Vault(VaultMessage::BiometricUnlockResult(v.map(Into::into))),
                );
            }
            VaultMessage::BiometricUnlockResult(res) => {
                // The password was typed, or the vault reset, while the
                // prompt was up: a late answer changes nothing.
                if self.vaults.cur().vault_ui.state != VaultState::Locked {
                    return Task::none();
                }
                match res {
                    Ok(password) => return self.unlock_vault_with(&password.into_zeroizing(), true),
                    Err(e) => {
                        tracing::warn!("biometric unlock failed: {e}");
                        let line = match e {
                            BioError::Invalidated | BioError::NotEnrolled => {
                                // Nothing left to retry with. The stored
                                // opt-in is settled after the unlock.
                                self.vaults.cur_mut().prefs.biometric_unlock_enabled = false;
                                "biometric_enrollment_gone"
                            }
                            BioError::Backend(_) => "biometric_unlock_error",
                            BioError::Denied | BioError::Unavailable => "biometric_unlock_failed",
                        };
                        return self.fall_back_to_password(line);
                    }
                }
            }
            VaultMessage::VaultShowPasswordFallback => {
                // Biometric-first lock screen: reveal the typed-password
                // form. The biometric button stays available below it, so
                // this is a per-lock choice, not a mode switch.
                self.vaults.cur_mut().vault_ui.password_fallback = true;
                self.vaults.cur_mut().vault_ui.error = None;
                return crate::widgets::focus_input(iced::widget::Id::new(
                    "vault-unlock-password",
                ));
            }
            VaultMessage::ToggleSetupBiometric => {
                self.vaults.cur_mut().vault_ui.setup_enable_biometric = !self.vaults.cur_mut().vault_ui.setup_enable_biometric;
            }
            // The parent routed us here, so anything else is a
            // grouping mistake, not a runtime case.
            m => return crate::dispatch::unrouted(m),
        }
        Task::none()
    }

    /// Say `line` on the lock screen over the typed-password layout, so the
    /// user is never stuck on a prompt the OS keeps rejecting, with the
    /// field the line sends them to focused.
    pub(super) fn fall_back_to_password(&mut self, line: &'static str) -> Task<Message> {
        self.vaults.cur_mut().vault_ui.error = Some(crate::i18n::t(line).to_string());
        self.vaults.cur_mut().vault_ui.password_fallback = true;
        crate::widgets::focus_input(iced::widget::Id::new("vault-unlock-password"))
    }
}
