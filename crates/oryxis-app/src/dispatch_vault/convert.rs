//! Changing a vault's file between plain and encrypted: at the first
//! unlock of a vault from before files were encrypted, with a vault's
//! first password, and when its password goes.
//!
//! It takes seconds on a large vault and nothing else may have the file
//! open, so the store leaves its slot for a worker and the vault stands at
//! `VaultState::Converting` meanwhile: a screen of its own, every message
//! that needs the vault refused (`lock_gate`), a lock done as soon as it
//! ends. A crash in the middle leaves one of the two files whole
//! (`oryxis_vault`), and the vault marked locked.

use oryxis_vault::{KdfParams, VaultStore};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::*;
use crate::vault_slots::mark_vault_locked;

/// The setting that owes the user [`Oryxis::say_plain_link`].
const PLAIN_LINK_UNSAID: &str = "hint_plain_link";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Conversion {
    /// The password was typed to unlock, and the file is still plain.
    AtUnlock,
    /// The setup step's password.
    FirstPassword(KdfParams),
    /// A password for a vault that has none.
    NewPassword(KdfParams),
    /// Another password. A sealed file is encrypted anew with it: a copy of
    /// the old key file opens nothing of it then.
    ChangedPassword(KdfParams),
    /// Back to a plain file with no password.
    NoPassword,
}

impl Conversion {
    pub(crate) fn removes_password(self) -> bool {
        self == Self::NoPassword
    }
}

/// A conversion under way (`OpenVault::converting`).
pub(crate) struct Converting {
    pub(crate) kind: Conversion,
    /// The worker's answer. The store is not `Clone`, so it cannot ride
    /// the message that says it is there.
    done: oneshot::Receiver<Converted>,
    /// A lock asked for meanwhile, and whether it keeps the sessions.
    lock_after: Option<bool>,
}

struct Converted {
    store: VaultStore,
    result: Result<(), VaultError>,
    password: Zeroizing<String>,
}

impl Oryxis {
    /// Convert the acting vault's file. Nothing but its store may have the
    /// file open here any more ([`Self::close_for_conversion`]).
    pub(super) fn convert_vault(&mut self, kind: Conversion, password: Zeroizing<String>) -> Task<Message> {
        let ov = self.vaults.cur_mut();
        let Some(mut store) = ov.store.take() else {
            return Task::none();
        };
        // The MCP server lets go of the file when it sees this.
        mark_vault_locked(ov.id, true);
        let (tx, done) = oneshot::channel();
        ov.converting = Some(Converting { kind, done, lock_after: None });
        ov.vault_ui.state = VaultState::Converting;
        ov.vault_ui.error = None;
        Task::perform(
            async move {
                let worked = tokio::task::spawn_blocking(move || {
                    let result = match kind {
                        Conversion::AtUnlock => {
                            let params = store.kdf_params().unwrap_or(KdfParams::DEFAULT).at_least_floor();
                            store.seal_file(&password, params)
                        }
                        Conversion::FirstPassword(params) => store.set_master_password_with_params(&password, params),
                        Conversion::ChangedPassword(params) if store.is_sealed() => {
                            store.change_password_and_keys(&password, params)
                        }
                        Conversion::NewPassword(params) | Conversion::ChangedPassword(params) => {
                            store.set_user_password_with_params(&password, params)
                        }
                        Conversion::NoPassword => store.remove_user_password(),
                    };
                    let _ = tx.send(Converted { store, result, password });
                });
                if let Err(e) = worked.await {
                    tracing::error!("the vault conversion did not finish: {e}");
                }
            },
            |()| Message::Vault(VaultMessage::VaultConverted),
        )
    }

    /// Close everything on the acting, open vault for a conversion: a soft
    /// lock in all but the lock screen, so its sessions go on and the open
    /// after it brings the rest back.
    pub(super) fn close_for_conversion(&mut self) -> Task<Message> {
        let ov = self.vaults.cur();
        // The lock leaves those of a vault with no password alone.
        if !ov.vault_ui.has_user_password {
            self.close_files(ov);
            // Should the app die before it hears of the end, the next start
            // stands before a locked vault, and a key of then opens these.
            if let Some(key) = ov.store.as_ref().and_then(|s| s.local_files_key().ok()) {
                crate::lock_outside::seal_waiting(ov.id, key.seal_key());
                self.close_kubeconfigs(ov, &key.seal_key());
            }
        }
        let (tasks, _) = self.close_vault_down(true);
        Task::batch(tasks)
    }

    /// A lock asked for while the file is being converted waits for the end
    /// of it; an explicit one also ends the sessions.
    pub(super) fn lock_after_conversion(&mut self, keep_sessions: bool) {
        if let Some(converting) = &mut self.vaults.cur_mut().converting {
            converting.lock_after = Some(keep_sessions && converting.lock_after != Some(false));
        }
    }

    pub(super) fn vault_converted(&mut self) -> Task<Message> {
        let Some(mut converting) = self.vaults.cur_mut().converting.take() else {
            return Task::none();
        };
        let Ok(Converted { store, result, password }) = converting.done.try_recv() else {
            // The worker died with the store: whatever stands on disk now
            // is opened like at a start.
            let task = self.reopen_vault_file();
            self.vaults.cur_mut().vault_ui.error = Some(crate::i18n::t("vault_convert_stopped").to_string());
            return task;
        };
        let failed = result.as_ref().err().map(|e| {
            tracing::warn!(kind = ?converting.kind, "the vault file was not converted: {e}");
            e.to_string()
        });
        let ov = self.vaults.cur_mut();
        let locked = store.is_locked();
        let set_up = !matches!(store.is_initialized(), Ok(false));
        ov.store = Some(store);
        if failed.is_none() {
            ov.vault_ui.has_user_password = converting.kind != Conversion::NoPassword;
        }
        // A debug log from before the vault was encrypted has its hosts in
        // it in full.
        if failed.is_none()
            && matches!(
                converting.kind,
                Conversion::AtUnlock | Conversion::FirstPassword(_) | Conversion::NewPassword(_)
            )
            && let Err(e) = crate::logging::clear()
        {
            tracing::warn!("the old debug log could not be deleted: {e}");
        }
        if locked || !set_up {
            // The first password did not take, or the change is done and
            // the file could not be opened again.
            ov.vault_ui.has_user_password = set_up;
            ov.vault_ui.state = if set_up { VaultState::Locked } else { VaultState::NeedSetup };
            ov.vault_ui.error = failed;
            mark_vault_locked(ov.id, set_up);
            return Task::none();
        }
        ov.vault_ui.state = VaultState::Unlocked;
        ov.vault_ui.password_input.zeroize();
        ov.vault_ui.password_visible = false;

        if let Some(keep_sessions) = converting.lock_after.filter(|_| ov.vault_ui.has_user_password) {
            self.write_pending_settings();
            // Opened far enough to be closed properly: the lock writes what
            // is owed and seals the local files under the key of now.
            self.load_data_from_vault();
            crate::lock_outside::on_unlock(self);
            if self.vaults.cur().store.as_ref().is_some_and(|s| s.plain_file_has_another_name()) {
                self.persist_setting(PLAIN_LINK_UNSAID, "true");
            }
            return self.teardown_for_lock(keep_sessions);
        }

        let first = matches!(converting.kind, Conversion::FirstPassword(_));
        let mut tasks = vec![if first { self.finish_vault_setup() } else { self.finish_vault_open() }];
        let ov = self.vaults.cur_mut();
        if ov.store.as_ref().is_some_and(|s| s.needs_sealing()) {
            ov.vault_ui.not_sealed = failed.clone();
        }
        match (converting.kind, failed) {
            (Conversion::AtUnlock, _) => self.biometric_after_unlock(&password),
            (Conversion::NoPassword, None) => {
                // A vault with no password has nothing to gate.
                if self.vaults.cur().prefs.biometric_unlock_enabled {
                    self.biometric_forget();
                    self.biometric_switch_off();
                }
            }
            (Conversion::ChangedPassword(_), None) => {
                tasks.push(self.show_toast(crate::i18n::t("password_updated").to_string()));
                tasks.push(self.biometric_password_changed(&password));
            }
            (Conversion::FirstPassword(_) | Conversion::NewPassword(_), None) => {
                tasks.extend(self.biometric_setup_enroll(&password));
            }
            (_, Some(error)) => {
                self.error_dialog = Some(crate::state::ErrorDialog {
                    title: crate::i18n::t("vault_convert_failed").to_string(),
                    body: error,
                    link: None,
                    action: None,
                });
            }
        }
        if converting.kind != Conversion::NoPassword {
            self.offer_plain_copies();
        }
        Task::batch(tasks)
    }

    /// Say which unencrypted copies of the vault are left: those of a repair,
    /// with an offer to delete them (Settings > Security goes on listing
    /// them), and the old file under a second name, which is not known.
    fn offer_plain_copies(&mut self) {
        let ov = self.vaults.cur();
        let linked = ov.store.as_ref().is_some_and(|s| s.plain_file_has_another_name());
        if !ov.plain_copies.is_empty() && self.error_dialog.is_none() {
            self.offer_repair_copies();
        }
        if linked {
            self.say_plain_link();
        }
    }

    /// A lock came during the encryption, before [`Self::offer_plain_copies`]
    /// had its say about the second name: this unlock says it.
    pub(super) fn say_plain_link_left(&mut self) {
        let store = self.vaults.cur().store.as_ref();
        if store.is_some_and(|s| s.get_setting(PLAIN_LINK_UNSAID).ok().flatten().as_deref() == Some("true")) {
            self.say_plain_link();
            self.persist_setting(PLAIN_LINK_UNSAID, "false");
        }
    }

    fn say_plain_link(&mut self) {
        // Nothing says it later, so it does not wait for its turn.
        let said = crate::i18n::t("vault_plain_link_body");
        match &mut self.error_dialog {
            Some(dialog) => dialog.body = format!("{}\n\n{said}", dialog.body),
            None => {
                self.error_dialog = Some(crate::state::ErrorDialog {
                    title: crate::i18n::t("vault_plain_copies_title").to_string(),
                    body: said.to_string(),
                    link: None,
                    action: None,
                });
            }
        }
    }

    fn offer_repair_copies(&mut self) {
        let copies = &self.vaults.cur().plain_copies;
        let list = copies.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n");
        self.error_dialog = Some(crate::state::ErrorDialog {
            title: crate::i18n::t("vault_plain_copies_title").to_string(),
            body: format!("{}\n\n{list}", crate::i18n::t("vault_plain_copies_body")),
            link: None,
            action: Some(crate::state::ErrorDialogAction {
                label: crate::i18n::t("vault_plain_copies_delete").to_string(),
                message: Box::new(Message::Vault(VaultMessage::DeletePlainCopies)),
                danger: true,
            }),
        });
    }

    /// Overwriting files the size of a vault is a worker's job.
    pub(super) fn delete_plain_copies(&mut self) -> Task<Message> {
        let copies = self.vaults.cur().plain_copies.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || oryxis_vault::remove_copies(&copies).map_err(|e| e.to_string()))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
            },
            |done| Message::Vault(VaultMessage::PlainCopiesDeleted(done)),
        )
    }

    pub(super) fn plain_copies_deleted(&mut self, done: Result<usize, String>) -> Task<Message> {
        self.vaults.cur_mut().note_file_facts();
        self.show_toast(match done {
            Ok(n) => crate::i18n::t("vault_plain_copies_deleted").replacen("{n}", &n.to_string(), 1),
            Err(e) => e,
        })
    }
}
