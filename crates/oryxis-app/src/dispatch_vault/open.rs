//! Getting into the vault: the first-run setup screen and the lock
//! screen. Create it with a master password, create it without one,
//! reset a vault whose password is lost, or unlock an existing one.
//!
//! Every arm here ends with an open vault or an error on the same
//! screen; nothing in this file runs while the vault is unlocked.

use zeroize::Zeroizing;

use super::*;

/// What has to be typed before a vault is destroyed (its name does too).
/// Not translated: the prompt quotes it.
pub(crate) const DESTROY_WORD: &str = "DESTROY";

impl Oryxis {
    pub(super) fn handle_vault_open(
        &mut self,
        message: VaultMessage,
    ) -> Task<Message> {
        match message {
            // -- Vault --
            VaultMessage::VaultPasswordChanged(pw) => {
                self.vaults.cur_mut().vault_ui.password_input = pw.into_inner();
            }
            VaultMessage::VaultTogglePasswordVisibility => {
                self.vaults.cur_mut().vault_ui.password_visible = !self.vaults.cur_mut().vault_ui.password_visible;
            }
            VaultMessage::VaultSetup => {
                if self.vaults.cur().vault_ui.password_input.chars().count() < MIN_PASSWORD_CHARS {
                    self.vaults.cur_mut().vault_ui.error =
                        Some(crate::i18n::t("password_too_short").to_string());
                    return Task::none();
                }
                // Phase 1 (E1): calibrate Argon2id off the UI thread, then
                // apply on `VaultKdfCalibrated`. A doubled click while the
                // spinner is up is a no-op.
                if self.vaults.cur().vault_ui.calibrating {
                    return Task::none();
                }
                self.vaults.cur_mut().vault_ui.calibrating = true;
                self.vaults.cur_mut().vault_ui.error = None;
                // Snapshot the confirmed password: the input stays live
                // during the calibration and must not be re-read at apply
                // time (see `pending_kdf_pw`).
                self.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(self.vaults.cur_mut().vault_ui.password_input.clone());
                return calibrate_kdf_task(crate::state::VaultPwOp::FirstSetup);
            }
            VaultMessage::VaultSkipPassword => {
                if let Some(vault) = &mut self.vaults.cur_mut().store {
                    match vault.create_without_password() {
                        Ok(()) => {
                            self.vaults.cur_mut().vault_ui.state = VaultState::Unlocked;
                            self.vaults.cur_mut().vault_ui.error = None;
                            return self.finish_vault_setup();
                        }
                        Err(VaultError::InvalidPassword) => {
                            self.vaults.cur_mut().vault_ui.error = Some(
                                crate::i18n::t("vault_already_has_password").to_string(),
                            );
                        }
                        Err(e) => {
                            self.vaults.cur_mut().vault_ui.error = Some(format!("Failed to create vault: {}", e));
                        }
                    }
                }
            }
            VaultMessage::VaultDestroyConfirm => {
                let ui = &mut self.vaults.cur_mut().vault_ui;
                ui.destroy_confirm = !ui.destroy_confirm;
                ui.destroy_input.clear();
            }
            VaultMessage::VaultDestroyInputChanged(typed) => {
                self.vaults.cur_mut().vault_ui.destroy_input = typed;
            }
            VaultMessage::VaultDestroy => {
                if self.vaults.cur().vault_ui.state != VaultState::Locked || !self.destroy_confirmed() {
                    return Task::none();
                }
                return self.destroy_vault();
            }
            VaultMessage::VaultUnlock => {
                // Taken out of the field whatever comes next: a password
                // mistyped by one letter must not wait there for the next
                // person to reveal it.
                let typed = Zeroizing::new(std::mem::take(&mut self.vaults.cur_mut().vault_ui.password_input));
                self.vaults.cur_mut().vault_ui.password_visible = false;
                // Nothing typed (Enter on an empty field) is no attempt.
                if typed.is_empty() || self.vaults.cur().vault_ui.state != VaultState::Locked {
                    return Task::none();
                }
                let now = std::time::Instant::now();
                if let Some(wait) = self.vaults.cur().vault_ui.unlock_wait(now) {
                    self.vaults.cur_mut().vault_ui.error = Some(unlock_wait_text(wait));
                    return focus_unlock_field();
                }
                return self.unlock_vault_with(&typed, false);
            }
            // The parent routed us here, so anything else is a
            // grouping mistake, not a runtime case.
            m => return crate::dispatch::unrouted(m),
        }
        Task::none()
    }

    /// Unlock the acting vault with `password`: typed, or handed over by the
    /// OS keystore after its check (`from_keystore`), in which case it never
    /// touches the password field and a miss does not count towards the
    /// delay of mistyped ones. The only way in for either.
    pub(super) fn unlock_vault_with(&mut self, password: &Zeroizing<String>, from_keystore: bool) -> Task<Message> {
        let Some(vault) = self.vaults.cur_mut().store.as_mut() else {
            return Task::none();
        };
        match vault.unlock(password) {
            Ok(()) => {
                let ui = &mut self.vaults.cur_mut().vault_ui;
                ui.state = VaultState::Unlocked;
                ui.error = None;
                ui.failed_unlocks = 0;
                ui.retry_at = None;
                ui.destroy_confirm = false;
                ui.destroy_input.clear();
                // Next lock screen leads with biometrics again (a one-time
                // fallback choice shouldn't stick).
                ui.password_fallback = false;
                // Stamp the unlock so the key router can swallow the Enter
                // that submitted the password (it arrives one message
                // later, post-unlock; see `Oryxis::last_unlock`).
                self.last_unlock = Some(std::time::Instant::now());
                // A file from before files were encrypted, while nothing
                // else has it open.
                if self.vaults.cur().store.as_ref().is_some_and(|s| s.needs_sealing()) {
                    return self.convert_vault(Conversion::AtUnlock, password.clone());
                }
                // Its password may have gone in another window since this
                // one drew the lock screen.
                let ov = self.vaults.cur_mut();
                let flag = ov.store.as_ref().and_then(|s| s.get_setting("has_user_password").ok().flatten());
                ov.vault_ui.has_user_password = flag.as_deref() != Some("0");
                let protected = ov.vault_ui.has_user_password;
                let opened = self.finish_vault_open();
                self.say_plain_link_left();
                if protected {
                    self.biometric_after_unlock(password);
                }
                return opened;
            }
            // The stored password is from before a change this device's
            // keystore never heard of. No retry helps, and it is of no use.
            Err(VaultError::InvalidPassword) if from_keystore => {
                self.biometric_forget();
                self.vaults.cur_mut().prefs.biometric_unlock_enabled = false;
                return self.fall_back_to_password("biometric_password_outdated");
            }
            Err(VaultError::InvalidPassword) => {
                let now = std::time::Instant::now();
                let ui = &mut self.vaults.cur_mut().vault_ui;
                ui.unlock_missed(now);
                ui.error = Some(match ui.unlock_wait(now) {
                    Some(wait) => format!("Invalid password. {}", unlock_wait_text(wait)),
                    None => "Invalid password".into(),
                });
                // The press on "Unlock" took the keyboard away, and the
                // next try would be typed into nothing.
                return focus_unlock_field();
            }
            // Not the password: the file, or what belongs beside it. The
            // open-failed screen says which, and repairs a damaged one with
            // the keys the password just gave.
            Err(
                e @ (VaultError::KeyFileMissing | VaultError::KeyFileMismatch | VaultError::VaultFileMissing),
            ) => self.vaults.cur_mut().refuse(&e),
            Err(e) if e.is_corrupt() => {
                tracing::error!("the vault is damaged: {e}");
                let path = vault.db_path().to_path_buf();
                let ov = self.vaults.cur_mut();
                ov.damaged_keys = oryxis_vault::VaultStore::keys_for(&path, password).ok();
                ov.path = Some(path);
                ov.refuse(&e);
            }
            Err(e) => self.vaults.cur_mut().vault_ui.error = Some(e.to_string()),
        }
        Task::none()
    }

    /// Whether what was typed under "Forgot password" names the act: the
    /// word, or this vault's own name.
    pub(crate) fn destroy_confirmed(&self) -> bool {
        let typed = self.vaults.cur().vault_ui.destroy_input.trim();
        typed == DESTROY_WORD || (!typed.is_empty() && typed == self.vault_name(self.vaults.cur().id))
    }

    /// Erase the acting vault, whose password is lost, and start it over
    /// empty. No key is needed: the files go, they are not rewritten.
    /// Another program on the file stops it with everything still there.
    ///
    /// The soft lock may have kept its sessions alive behind this very
    /// screen, so the full teardown runs first and nothing of the old
    /// vault (a tab, a list, a recording) is left for the new one, which
    /// is a fresh `OpenVault` on a fresh file.
    fn destroy_vault(&mut self) -> Task<Message> {
        let id = self.vaults.cur().id;
        let teardown = self.teardown_for_lock(false);
        let Some(path) = self
            .vaults
            .cur()
            .path
            .clone()
            .or_else(|| self.vaults.cur().store.as_ref().map(|s| s.db_path().to_path_buf()))
        else {
            return teardown;
        };
        // Handles first: Windows refuses to delete an open file.
        self.vaults.cur_mut().store = None;
        if let Err(e) = oryxis_vault::remove_vault(&path) {
            tracing::warn!("the vault was not destroyed: {e}");
            let said = match e {
                VaultError::SealBusy => crate::i18n::t("vault_destroy_busy").to_string(),
                e => e.to_string(),
            };
            let reopened = self.reopen_vault_file();
            self.vaults.cur_mut().vault_ui.error = Some(said);
            return Task::batch([teardown, reopened]);
        }
        crate::lock_outside::on_deleted(id);
        // The spool's rows were sealed under a key that went with it.
        self.vaults.cur_mut().spool = Default::default();
        crate::session_spool::SessionSpool::remove_for(id);
        self.drop_parked_views_of(id);
        if self.biometric_available {
            crate::biometric::forget_account_of(&path);
        }
        forget_host_settings(id);
        let opened = oryxis_vault::VaultStore::open(&path);
        self.vaults.insert(self.new_open_vault(id, Some(path), opened));
        self.onboarding_slide = 0;
        // Its hosts, chords and trusted state were the old vault's.
        self.refresh_vault_presence();
        teardown
    }

    /// A vault set up just now, with a password or without: everything an
    /// open gives, and what waited for there to be a vault.
    pub(super) fn finish_vault_setup(&mut self) -> Task<Message> {
        self.write_pending_settings();
        let opened = self.finish_vault_open();
        Task::batch([
            opened,
            // Onboarding's import offer.
            self.take_onboarding_import_task(),
            // The export a vault made by "Import as a new vault" waited
            // for: its key exists now.
            self.take_pending_import(),
            // The app's own fetches, deferred from boot until the
            // onboarding had its say on offline mode.
            Task::batch(self.boot_fetch_tasks()),
            crate::widgets::focus_input(iced::widget::Id::new("search-dashboard")),
        ])
    }

    /// The settings a new vault takes over from another one.
    pub(super) fn write_pending_settings(&mut self) {
        let ov = self.vaults.cur_mut();
        let rows = std::mem::take(&mut ov.pending_settings);
        let Some(store) = &ov.store else {
            return;
        };
        for (key, value) in rows {
            if let Err(e) = store.set_setting(&key, &value) {
                tracing::warn!("copying setting {key} into the new vault: {e}");
            }
        }
    }

    /// Open the acting vault's file again, as at a start: the user put a
    /// missing file back, or a conversion died with the store.
    pub(super) fn reopen_vault_file(&mut self) -> Task<Message> {
        let ov = self.vaults.cur_mut();
        let id = ov.id;
        // Its sessions may have gone on while it was locked.
        let (spool, logs) = (std::mem::take(&mut ov.spool), std::mem::take(&mut ov.queued_logs));
        let Some(path) = ov.path.clone() else {
            return Task::none();
        };
        let opened = oryxis_vault::VaultStore::open(&path);
        let mut fresh = self.new_open_vault(id, Some(path), opened);
        fresh.spool = spool;
        fresh.queued_logs = logs;
        self.vaults.insert(fresh);
        self.vault_shown()
    }

    /// Everything a vault owes the moment it opens (by its password, or
    /// shown for the first time without one): its data, the recordings a
    /// soft lock spooled, the ssh-agent, its sync engine, its auto-start
    /// forwards, plugin tasks, and the landing of a launch argument or
    /// of the strip it left. One place, so a vault opened from the
    /// switcher or the start picker gets what an unlock gives.
    pub(crate) fn finish_vault_open(&mut self) -> Task<Message> {
        // Its idle clock starts at the open, not at whatever input its
        // windows last saw before a lock.
        self.vaults.cur_mut().last_user_activity = std::time::Instant::now();
        crate::vault_slots::mark_vault_locked(self.vaults.current_id(), false);
        // Back from a lock, not the start of the app: what was asked of
        // it while it was locked was not necessarily asked by its owner.
        let relocked = self.vaults.cur().open_tabs_restored;
        // What its live sessions had to report while it was locked, before
        // the history lists are read.
        for entry in std::mem::take(&mut self.vaults.cur_mut().queued_logs) {
            self.vaults.cur_mut().add_history_row(entry);
        }
        self.load_data_from_vault();
        let strip = self.mcp_strip_embedded_password();
        let ov = self.vaults.cur_mut();
        ov.note_file_facts();
        // The strip may have changed under the lock, when nothing of it
        // could be written: the next update takes the snapshot again.
        self.open_tabs_signature = 0;
        // What the recordings spooled under a soft
        // lock goes into the vault now, ahead of the
        // live panes' buffers. Explicit, because the
        // flush tick only remounts while some pane
        // is still recording, and a session closed
        // under the lock left a spool with no pane.
        self.flush_session_logs();
        crate::lock_outside::on_unlock(self);
        // Re-arm the ssh-agent's dedicated handle if a
        // runtime survived a soft lock.
        self.agent_on_unlock();
        // Bring the sync engine up now that the
        // vault is open, if the user left it on. Only
        // the P2P transport has a background engine;
        // the snapshot transports reconcile on the
        // cadence subscription.
        let sync_task = if self.vaults.cur().sync.enabled && self.sync_uses_p2p() {
            self.start_sync_engine()
        } else {
            Task::none()
        };
        // Auto-start port forward rules now that the
        // vault (and its credentials) is open.
        let mut unlock_tasks = vec![sync_task, strip];
        unlock_tasks.extend(self.auto_start_port_forwards());
        // The git card's availability probe spawns a
        // subprocess, so it runs as a task (never in
        // `view()`). Same probe the boot path and
        // `TransportChanged` fire.
        if self.vaults.cur().sync.transport == "git" {
            unlock_tasks
                .push(crate::dispatch_git_sync::git_availability_task());
        }
        // Plugin migrate-install + auto-update: for a
        // password vault these are deferred from boot
        // to here, now that the plugin rows are loaded
        // (boot saw a locked vault with no rows).
        unlock_tasks.extend(self.spawn_plugin_unlock_tasks());
        // The terminal font pack heal, now that the
        // picked family and weight are known.
        unlock_tasks.extend(self.unlock_fetch_tasks());
        // Explorer's drags refused to an elevated process: said once.
        self.say_explorer_drops_blocked();
        self.say_renderer_fell_back();
        // One-time performance-mode auto-enable notice.
        unlock_tasks.push(self.take_perf_mode_toast_task());
        // Bring the ssh-agent up if the user left it on.
        unlock_tasks.push(self.agent_boot_task());
        // The lock sweep dropped the History content-search
        // results (decrypted excerpts must not sit behind the
        // lock screen) but the chip and the typed query survive,
        // consistent with the soft-lock promise that state comes
        // back. Re-arm the debounced search here so an active
        // chip reflects live results again instead of rendering
        // active over nothing until the next keystroke.
        if self.vaults.cur().history_search_content {
            unlock_tasks.push(self.history_content_debounce());
        }
        // The restored strip's landing (issue #229),
        // TAKEN here whatever wins below, so a later
        // unlock (a soft lock's) finds nothing to
        // land on. A launch argument outranks it
        // entirely (no select AND no dial: the
        // argument dials in the foreground, and two
        // dials at once would share the prompt
        // slots); otherwise its dial runs now and
        // its select is the last branch below.
        let outranked = self
            .pending_auto_connect
            .is_some_and(|id| self.vaults.cur().connections.iter().any(|c| c.id == id))
            || self.pending_deep_link.is_some()
            || self.pending_connect_target.is_some();
        let landing = self.take_launch_landing_task(outranked);
        unlock_tasks.extend(landing.dial);
        // The ZMODEM staging sweep, once, now that the
        // download folder setting is known.
        unlock_tasks.extend(self.zmodem_sweep_task());
        // After a manual unlock, fire any deferred
        // `--connect <uuid>` from the launch CLI args (or a
        // tray recent opened into a locked vault). Taken
        // only by the vault that holds the host: another
        // vault unlocked first leaves it waiting.
        if let Some(idx) = self.pending_auto_connect.and_then(|connect_id| {
            self.vaults.cur().connections.iter().position(|c| c.id == connect_id)
        }) {
            self.pending_auto_connect = None;
            if relocked {
                let host = &self.vaults.cur().connections[idx];
                let (name, id) = (host.label.clone(), host.id);
                self.ask_queued_connect(&name, Message::Tray(crate::app::TrayMessage::OpenHost(id)));
            } else {
                unlock_tasks.push(Task::done(Message::Ssh(SshMessage::ConnectSsh(idx))));
            }
        } else if let Some(link) = self.pending_deep_link.take() {
            // A deep link clicked at the lock screen
            // routes now, and its own navigation
            // replaces the default landing focus.
            let route = self.handle_deep_link(link);
            unlock_tasks.push(route);
        } else if let Some(target) = self.pending_connect_target.take() {
            // `oryxis user@host` launched into a locked
            // vault: dial now that credentials and
            // known_hosts are readable.
            if relocked {
                let name = target.clone();
                self.ask_queued_connect(&name, Message::Tray(crate::app::TrayMessage::ConnectTarget(target)));
            } else {
                let route = self.handle_connect_target(&target);
                unlock_tasks.push(route);
            }
        } else if let Some(landing) = landing.select {
            // Below every launch argument: an
            // argument says where to open, the
            // landing only says where the user was.
            // The "connect at launch" queue needs no
            // kick at this site: the funnel runs at
            // the end of this update.
            unlock_tasks.push(landing);
        } else {
            // Land on Home with the host search focused
            // so the user can type / keyboard-navigate
            // immediately (matches ChangeView behavior).
            unlock_tasks.push(crate::widgets::focus_input(
                iced::widget::Id::new("search-dashboard"),
            ));
        }
        Task::batch(unlock_tasks)
    }
}

impl Oryxis {
    /// Ask before opening a connection that was requested while the vault
    /// was locked (a second launch with a target, a tray entry): anyone
    /// at the PC could have asked for it.
    fn ask_queued_connect(&mut self, name: &str, action: Message) {
        self.error_dialog = Some(crate::state::ErrorDialog {
            title: crate::i18n::t("queued_connect_title").to_string(),
            body: crate::i18n::t("queued_connect_body").replacen("{name}", name, 1),
            link: None,
            action: Some(crate::state::ErrorDialogAction {
                label: crate::i18n::t("queued_connect_confirm").to_string(),
                message: Box::new(action),
                danger: false,
            }),
        });
    }
}

/// Put the keyboard back in the lock screen's password field.
fn focus_unlock_field() -> Task<Message> {
    crate::widgets::focus_input(iced::widget::Id::new("vault-unlock-password"))
}

/// The lock screen's line while it takes no password.
pub(crate) fn unlock_wait_text(wait: std::time::Duration) -> String {
    crate::i18n::t("unlock_wait").replacen("{n}", &wait.as_secs_f32().ceil().max(1.0).to_string(), 1)
}

/// Forget what this device kept about vault `id`'s hosts (their chords,
/// the folders their desktops may write to): the hosts are gone.
fn forget_host_settings(id: uuid::Uuid) {
    let Some(device) = oryxis_vault::device::installed() else { return };
    let Some(entry) = device.entry(id) else { return };
    let chords = entry.host_hotkeys.keys().map(|host| device.set_host_hotkey(id, *host, None));
    let folders = entry.rdp_folders.keys().map(|host| device.set_rdp_folder(id, *host, None));
    for result in chords.chain(folders) {
        if let Err(e) = result {
            tracing::warn!("could not forget a destroyed vault's host setting: {e}");
        }
    }
}
