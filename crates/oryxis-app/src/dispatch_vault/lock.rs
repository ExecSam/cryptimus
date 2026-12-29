//! Leaving the vault, by hand or by idle timer.
//!
//! Every way out is one teardown (`teardown_for_lock`): what still has
//! to be written is written, whatever works for the vault is stopped or
//! refused, everything read out of it is forgotten, and the key goes
//! last. `SoftLockVault` keeps the live sessions, connected but hidden
//! and out of reach (an established channel never needs the key again);
//! `LockVault` and the destruction of a vault sever them.

use super::*;

impl Oryxis {
    pub(super) fn handle_vault_lock(
        &mut self,
        message: VaultMessage,
    ) -> Task<Message> {
        match message {

            // ── Manual lock confirmation ──
            VaultMessage::LockVaultConfirm => {
                // Lock Vault tears every live session and tab down, so the
                // button asks first (an accidental click would sever all
                // open connections). Close the surface that fired it (the
                // burger menu; the palette already closes on activate) so
                // the confirm layers over a plain view, mirroring
                // RequestClearHistory's overlay close.
                self.vaults.cur_mut().panels.burger_menu = false;
                if self.vaults.cur().vault_ui.has_user_password {
                    // A standing choice saved from the dialog's "always
                    // use the selected option" opt-in commits directly;
                    // Settings > Security exposes the same value so the
                    // dialog can be brought back ("ask", the default).
                    match self.vaults.cur().prefs.manual_lock_action.as_str() {
                        "sleep" => {
                            return Task::done(Message::Vault(VaultMessage::SoftLockVault));
                        }
                        "lock" => {
                            return Task::done(Message::Vault(VaultMessage::LockVault));
                        }
                        _ => {
                            // The opt-in never carries over from an
                            // earlier arming: a stale check would turn a
                            // one-off choice into a standing one.
                            self.vaults.cur_mut().vault_ui.lock_confirm_remember = false;
                            self.vaults.cur_mut().vault_ui.lock_confirm = true;
                        }
                    }
                }
            }
            VaultMessage::CancelLockVaultConfirm => {
                self.vaults.cur_mut().vault_ui.lock_confirm = false;
            }
            VaultMessage::LockVaultConfirmRememberToggled => {
                self.vaults.cur_mut().vault_ui.lock_confirm_remember = !self.vaults.cur_mut().vault_ui.lock_confirm_remember;
            }
            VaultMessage::LockVaultConfirmProceed { sleep } => {
                // Persist the standing choice BEFORE committing: both lock
                // paths sweep dialog state, and the soft lock zeroizes the
                // key (settings survive; the vault stays readable for
                // settings without the master key).
                if self.vaults.cur().vault_ui.lock_confirm_remember {
                    let value = if sleep { "sleep" } else { "lock" };
                    self.vaults.cur_mut().prefs.manual_lock_action = value.into();
                    self.persist_setting("manual_lock_action", value);
                }
                return Task::done(Message::Vault(if sleep {
                    VaultMessage::SoftLockVault
                } else {
                    VaultMessage::LockVault
                }));
            }

            // ── Vault lock (manual + idle auto-lock) ──
            VaultMessage::SoftLockVault => {
                // Soft lock: the user walked away, not "I'm done", so
                // long-running remote work survives it. What the
                // recordings produce meanwhile is spooled to disk under a
                // key of this process (`session_spool`) and drained after
                // the unlock. A vault without a master password has
                // nothing to lock behind.
                let ov = self.vaults.cur();
                if ov.unlocked() && ov.vault_ui.has_user_password {
                    return self.teardown_for_lock(true);
                }
                self.lock_after_conversion(true);
            }
            VaultMessage::LockVault => {
                self.lock_after_conversion(false);
                let ov = self.vaults.cur();
                if !matches!(ov.vault_ui.state, VaultState::Unlocked | VaultState::Locked) {
                    return Task::none();
                }
                if !ov.vault_ui.has_user_password {
                    // No password to ask for: the vault would reopen at
                    // once, so the lock says that instead of pretending.
                    self.vaults.cur_mut().vault_ui.lock_confirm = false;
                    return self.show_toast(crate::i18n::t("vault_lock_needs_password").to_string());
                }
                // Also on a vault the idle timer locked already: "Lock"
                // then ends the sessions the soft lock kept.
                return self.teardown_for_lock(false);
            }
            // The parent routed us here, so anything else is a
            // grouping mistake, not a runtime case.
            m => return crate::dispatch::unrouted(m),
        }
        Task::none()
    }

    /// Take the acting vault from open (or softly locked) to locked. The
    /// order is the point: everything that writes the vault runs first,
    /// everything that could still ask something of it is stopped or
    /// answered no, and only then does the key go.
    ///
    /// `keep_sessions` is the soft lock: terminals, SFTP tabs, tunnels
    /// and forwards stay up behind the lock screen, where the message
    /// gate (`lock_gate`) keeps them out of reach. Shared by both locks,
    /// the idle timer and [`Self::destroy_vault`].
    pub(crate) fn teardown_for_lock(&mut self, keep_sessions: bool) -> Task<Message> {
        let (mut tasks, in_view) = self.close_vault_down(keep_sessions);
        let ov = self.vaults.cur_mut();
        if let Some(store) = ov.store.as_mut() {
            // Closed even where the file is still plain: another program
            // may be about to encrypt it.
            store.release();
        }
        if ov.vault_ui.has_user_password {
            crate::vault_slots::mark_vault_locked(ov.id, true);
        }
        // Land the keyboard in the unlock field, in the window that shows
        // this vault's lock screen.
        if in_view {
            tasks.push(crate::widgets::focus_input(iced::widget::Id::new("vault-unlock-password")));
        }
        Task::batch(tasks)
    }

    /// [`Self::teardown_for_lock`] up to the key, which a conversion of the
    /// file still needs. Answers what is left to run and whether the window
    /// in the fields shows the vault.
    pub(super) fn close_vault_down(&mut self, keep_sessions: bool) -> (Vec<Task<Message>>, bool) {
        let vault = self.vaults.current_id();
        let was_unlocked = self.vaults.cur().unlocked();
        let mut tasks: Vec<Task<Message>> = Vec::new();

        // 1. What is still owed to the vault, while its key is here.
        if was_unlocked {
            // A debouncing host-editor auto-save. Interrupted: a lock
            // concluded nothing, so a half-typed Parent Group name must
            // not become a vault group.
            self.editor_flush_interrupted();
            // A chat turn being written stops here and is saved as it
            // stands; a tool it wanted to run is never run.
            for idx in self.tabs_of_vault(vault) {
                if let Some(handle) = self.tabs[idx].chat_task.take() {
                    handle.abort();
                }
                self.tabs[idx].chat_loading = false;
                self.flush_chat_history(idx);
            }
        }
        if keep_sessions {
            self.flush_session_logs();
            let in_view = self.vaults.window_id() == vault;
            self.persist_open_tabs_here(in_view);
        } else {
            self.end_vault_recordings();
            // An explicit lock ends its sessions, so the next launch has
            // no strip of theirs to bring back (issue #206).
            if was_unlocked && self.vaults.cur().prefs.restore_tabs_on_launch {
                self.persist_setting("open_tabs", "[]");
                self.persist_setting("open_tabs_active", "");
                self.open_tabs_signature = 0;
            }
        }

        // 2. Everything holding a key or a handle of its own.
        if let Some(tx) = self.vaults.cur_mut().sync.abort_tx.take() {
            let _ = tx.send(());
        }
        self.stop_sync_engine();
        self.sweep_cloud_sync();
        // Also aborts a deploy in flight and closes its SSH session.
        self.vaults.cur_mut().sync.relay_deploy.reset_probe();
        // The ssh-agent goes dark (keys ungated); the listener stays up
        // so a `git` sees an empty agent.
        self.agent_on_lock();
        // A sudo question from `oryxis-mcp` for this vault is refused:
        // its answer could not be signed.
        self.mcp_sudo_on_lock();
        // The tray, the taskbar, the notices, the clipboard, and the plain
        // files other programs were handed: sealed with the key while it
        // is here, and found through lists that are wiped below.
        crate::lock_outside::on_lock(self);

        // 3. Work in progress and questions waiting for an answer.
        self.stop_vault_work();
        let scope = self.lock_sweep_scope();
        self.sweep_app_surface_for_lock(scope);
        let mut in_view = scope.in_view;
        if !keep_sessions {
            // Reads the rules, so before they are forgotten.
            tasks.push(self.stop_vault_forwards());
            in_view = self.sever_vault_sessions();
            self.clear_terminal_tab_memory();
            if in_view {
                self.active_view = View::Dashboard;
            }
        }

        // 4. What was read out of it.
        self.vaults.cur_mut().wipe_for_lock(keep_sessions);
        (tasks, in_view)
    }

    /// The indices of the terminal tabs of vault `vault`.
    fn tabs_of_vault(&self, vault: uuid::Uuid) -> Vec<usize> {
        let window = self.vaults.window_id();
        (0..self.tabs.len()).filter(|&i| self.tabs[i].vault_or(window) == vault).collect()
    }

    /// Write the tail of every recording of the acting vault and stamp it
    /// ended: its panes are about to go.
    fn end_vault_recordings(&mut self) {
        self.flush_session_logs_final();
        let ended: Vec<uuid::Uuid> = self
            .tabs_of_vault(self.vaults.current_id())
            .into_iter()
            .flat_map(|i| self.tabs[i].terms_mut().filter_map(|t| t.session_log_id.take()).collect::<Vec<_>>())
            .collect();
        for log_id in ended {
            self.end_session_log_now(log_id);
        }
    }

    /// Stop what runs on the acting vault's behalf and would go on typing,
    /// opening or downloading behind the lock screen: snippet runs, a
    /// startup snippet still due, the downloads of an Open / Edit (each
    /// ends by starting an application), a trigger's question, dropped
    /// files waiting for their burst to end. Also forgets the app-level
    /// caches keyed by its records.
    fn stop_vault_work(&mut self) {
        let vault = self.vaults.current_id();
        let window = self.vaults.window_id();
        let panes: std::collections::HashSet<uuid::Uuid> = self
            .tabs_of_vault(vault)
            .into_iter()
            .flat_map(|i| self.tabs[i].pane_grid.panes.values().map(|p| p.id).collect::<Vec<_>>())
            .collect();
        self.snippet_runs.retain(|r| !panes.contains(&r.pane_id));
        self.startup_runs_due.retain(|(pane, ..)| !panes.contains(pane));
        if self.trigger_confirm.as_ref().is_some_and(|c| panes.contains(&c.pane_id))
            && let Some(card) = self.trigger_confirm.take()
            && let Some(pane) = self.term_by_id_mut(card.pane_id)
        {
            // Not a refusal the user gave: the next match may ask again.
            pane.triggers.entry(card.rule_id).or_default().asking = false;
        }
        if self.link_confirm.as_ref().is_some_and(|c| c.pane_id.is_some_and(|p| panes.contains(&p))) {
            self.link_confirm = None;
        }
        let owners: std::collections::HashSet<uuid::Uuid> = self
            .tabs_of_vault(vault)
            .into_iter()
            .map(|i| self.tabs[i]._id)
            .chain(self.sftp_tabs.iter().filter(|t| t.vault.unwrap_or(window) == vault).map(|t| t.id))
            .collect();
        self.edit_fetches.retain(|f| match f.surface {
            Some(crate::state::EditFetchSurface::SidebarFiles(pane)) => !panes.contains(&pane),
            Some(crate::state::EditFetchSurface::Sftp(owner)) => !owners.contains(&owner),
            None => window != vault,
        });
        if window == vault {
            self.pending_terminal_drops.clear();
            self.sftp.pending_drops.clear();
            self.os_drop_hover = false;
            self.drag_out_arm = None;
            // A desktop is given the clipboard again after the unlock: it
            // may have changed by then.
            self.rdp_clip_synced = None;
        }
        let groups: std::collections::HashSet<uuid::Uuid> =
            self.vaults.cur().groups.iter().map(|g| g.id).collect();
        self.cloud_dynamic_group_state.retain(|id, _| !groups.contains(id));
        self.sidebar_field_secret = None;
        self.sidebar_notes.clear();
        self.close_highlight_rule_editor();
        self.history_content_reset();
        // The login staged for mstsc is only read while it connects.
        crate::remote_desktop::sweep_stale_credentials();
    }

    /// End every session of the vault the code acts on: its terminal tabs
    /// and their remote sessions, its SFTP tabs, its desktop tunnels, the
    /// callback tunnels and prompts of its panes. Every other vault's go
    /// on. The window in the fields loses its own surface (SFTP buffer,
    /// tab in front) only when it shows this vault; another window keeps
    /// its tab in front at the index it has after the removal. Answers
    /// whether the window in the fields shows the vault. Shared by the
    /// manual lock and the deletion of a vault.
    pub(crate) fn sever_vault_sessions(&mut self) -> bool {
        let vault = self.vaults.current_id();
        let mine = |owner: Option<uuid::Uuid>| owner.is_none_or(|v| v == vault);
        // The window in the fields shows this vault (the
        // lock button), or another one ("Lock all", one
        // `ForVault` per vault): only the first has its own
        // surface reset here.
        let in_view = self.vaults.window_id() == vault;
        // Close live remote sessions, not just the panes
        // referencing them, so locking the vault really
        // severs the remote connections.
        for tab in self.tabs.iter().filter(|t| mine(t.vault)) {
            Self::close_tab_sessions(tab);
        }
        // Drop RDP/VNC tunnels too (each Arc drop cancels
        // the -L forward); locking severs everything. The
        // terminal's callback tunnels go the same way, and
        // a link waiting on an answer stops waiting.
        self.vaults.cur_mut().remote_desktop_forwards.clear();
        // And the login staged for mstsc: a client still
        // up holds it in memory, the store need not.
        crate::remote_desktop::sweep_stale_credentials();
        // The panes that stay are the other vaults'.
        let staying_panes: std::collections::HashSet<uuid::Uuid> = self
            .tabs
            .iter()
            .filter(|t| !mine(t.vault))
            .flat_map(|t| t.pane_grid.panes.values().map(|p| p.id))
            .collect();
        self.link_forwards.retain(|(pane, _), _| staying_panes.contains(pane));
        if self
            .link_confirm
            .as_ref()
            .is_some_and(|c| !c.pane_id.is_some_and(|p| staying_panes.contains(&p)))
        {
            self.link_confirm = None;
        }
        // A buffer parked for Save Output is the terminal's
        // text, gone with the terminal.
        self.save_output = None;
        // Standalone SFTP tabs ride their own SSH channels:
        // close every mounted session and drop the tabs (plus
        // their tab-order entries and the hoisted buffer), mirroring
        // the terminal teardown above. Without this an SFTP tab's
        // session Arc would outlive the lock screen and reappear
        // mounted after unlock.
        for tab in self.sftp_tabs.iter().filter(|t| mine(t.vault)) {
            if let Some(session) = &tab.state.left.session {
                session.close();
            }
            if let Some(session) = &tab.state.right.session {
                session.close();
            }
        }
        // The ACTIVE standalone tab's live state rides the
        // swap-on-focus buffer (`self.sftp`), not its parked
        // `state` slot (a taken default), so its sessions must
        // be closed here too: replacing the buffer below only
        // drops the Arc, and a clone held by an in-flight
        // transfer would keep the connection alive behind the
        // lock screen. A hybrid owner's mounts sit on pane
        // sessions already closed above; close() is idempotent.
        // Only when the buffer is this vault's: a window on another
        // vault holds that vault's.
        if in_view {
            if let Some(session) = &self.cur_sftp().left.session {
                session.close();
            }
            if let Some(session) = &self.cur_sftp().right.session {
                session.close();
            }
        }
        let gone_sftp: std::collections::HashSet<uuid::Uuid> = self
            .sftp_tabs
            .iter()
            .filter(|t| mine(t.vault))
            .map(|t| t.id)
            .collect();
        self.sftp_tabs.retain(|t| !mine(t.vault));
        self.tab_order.retain(|r| {
            !matches!(r, crate::state::TabRef::Sftp(id) if gone_sftp.contains(id))
        });
        if in_view {
            self.sftp = crate::state::SftpState::default();
            self.active_sftp = None;
        }
        // The progress card of a dial on one of these tabs
        // ends with it; one on a staying tab follows its
        // tab to the new index.
        let dialing = self
            .connecting
            .as_ref()
            .and_then(|c| self.tabs.get(c.tab_idx))
            .map(|t| (t._id, mine(t.vault)));
        if dialing.is_some_and(|(_, gone)| gone) {
            self.abort_progress_dial();
            self.connecting = None;
        }
        let active_id = self.active_tab.and_then(|i| self.tabs.get(i)).map(|t| t._id);
        self.tabs.retain(|t| !mine(t.vault));
        if let Some((id, false)) = dialing
            && let Some(c) = self.connecting.as_mut()
            && let Some(idx) = self.tabs.iter().position(|t| t._id == id)
        {
            c.tab_idx = idx;
        }
        // Another vault's window keeps its tab in front, at
        // the index it has now.
        self.active_tab = if in_view {
            None
        } else {
            active_id.and_then(|id| self.tabs.iter().position(|t| t._id == id))
        };
        in_view
    }
}

/// Which of the app's one-per-app surfaces a lock of the acting vault
/// may sweep ([`Oryxis::lock_sweep_scope`]): the idle lock of a vault in
/// the background, and "Lock all", run with another vault's window in
/// the fields, whose menus, dialogs, buffer and dials are not this
/// vault's to close.
#[derive(Clone, Copy)]
pub(crate) struct LockSweepScope {
    /// The window in the fields shows the locking vault.
    pub(crate) in_view: bool,
    /// The floating layer (menus, modals) was raised over a window on
    /// the locking vault.
    pub(crate) floats_mine: bool,
    /// The dial in progress (its prompts: host key, 2FA, auth switch)
    /// is a tab of the locking vault's.
    pub(crate) dial_mine: bool,
}

impl Oryxis {
    pub(crate) fn lock_sweep_scope(&self) -> LockSweepScope {
        let vault = self.vaults.current_id();
        let window = self.vaults.window_id();
        let in_view = window == vault;
        let floats_mine = self.vault_of_window(self.float_window) == vault;
        // A dial with a progress card is its tab's vault's; a prompt a
        // pane's reconnect raised belongs to whatever this window shows.
        let dial_mine = self
            .connecting
            .as_ref()
            .and_then(|c| self.tabs.get(c.tab_idx))
            .map(|t| t.vault_or(window) == vault)
            .unwrap_or(in_view);
        LockSweepScope { in_view, floats_mine, dial_mine }
    }

    /// The app-level half of a lock's sweep, soft or hard, each piece
    /// only when `scope` says it is the locking vault's.
    pub(crate) fn sweep_app_surface_for_lock(&mut self, scope: LockSweepScope) {
        let vault = self.vaults.current_id();
        let window = self.vaults.window_id();
        // The session player / log viewer hold DECRYPTED recording bytes
        // (a session that ran `cat /etc/shadow` keeps that output in the
        // emulator grid / rendered spans). Secret-bearing UI like a
        // revealed secret, with no vault written on it: swept whichever
        // vault locks; it can only be rebuilt from its vault anyway.
        self.session_player = None;
        self.viewing_session_log = None;
        // The burger menu is the vault's own (drawn by its windows).
        self.vaults.cur_mut().panels.burger_menu = false;
        if scope.floats_mine {
            self.overlay = None;
            self.card_context_menu = None;
            // Top-strip pickers (command palette, tab-jump, new-tab
            // picker) are NOT rendered over the lock screen, but their
            // `show_*` flags still make `any_modal_blocks_input()` true,
            // so the modal key router would keep processing arrows /
            // Enter for the hidden surface behind the lock screen (the
            // command palette could even dispatch an action while
            // locked). A careful-paste / snippet-variables confirm
            // parked over a live session is ARMED state: its keynav
            // default is the Confirm row, the lock screen never
            // re-records the modal ring, and a stray Enter on the lock
            // screen would inject the staged text into the still-live
            // session, the exact auto-run the careful paste exists to
            // stop. Close them and drop the stale modal recording.
            self.close_modal(crate::state::Modal::CommandPalette);
            self.close_modal(crate::state::Modal::TabJump);
            self.close_modal(crate::state::Modal::NewTabPicker);
            self.close_modal(crate::state::Modal::CarefulPaste);
            self.close_modal(crate::state::Modal::SnippetVars);
            self.pending_paste_install = None;
            self.pending_paste_snippet = None;
            // A dialog of the unlocked app must not outlive the lock: its
            // action is one click from a vault whose owner walked away,
            // and its text names what is in it. The rest hold typed
            // names, terminal text or another vault's password.
            self.error_dialog = None;
            self.vault_dialog = None;
            self.host_transfer = None;
            self.save_output = None;
            self.tab_rename = None;
            self.clear_history_confirm = false;
            self.local_shell_picker_open = false;
            self.local_terminal_add_open = false;
            self.plugin_install_modal = None;
            self.icon_color_popover = None;
            self.toast = None;
            self.modal_nav_reset();
        }
        if scope.in_view {
            // The SFTP buffer in the fields is this window's: its row
            // menu (a dropdown, not a Modal, so the modal sweep never
            // reaches it; left armed, the Enter that submits the unlock
            // password activated its stale default row, issue #169) and
            // its dialogs, which carry remote paths and live action
            // buttons; a watch holding a pending save goes with them.
            self.sftp.row_menu = None;
            self.sftp.picker_open = false;
            self.sftp.new_entry = None;
            self.sftp.new_link = None;
            self.sftp.rename = None;
            self.sftp.delete_confirm.clear();
            self.sftp.properties = None;
            self.sftp.edit_watches.clear();
            self.sftp_edit_reopen = None;
            // Monitor samples are host telemetry gathered while unlocked;
            // a locked screen shows nothing about the fleet. The stamp
            // bump inside makes a probe still in flight land dead.
            self.monitor_reset_all();
        }
        // Watches parked in this vault's standalone / hybrid tab states
        // feed the same 2 s tick; left alive they would keep uploading
        // local saves (under an autosave grant) behind the lock screen,
        // and dirty ones would re-prompt after unlock. Another vault's
        // tabs keep theirs.
        for tab in self.sftp_tabs.iter_mut().filter(|t| t.vault.unwrap_or(window) == vault) {
            tab.state.edit_watches.clear();
        }
        let mut panes: Vec<uuid::Uuid> = Vec::new();
        for tab in self.tabs.iter_mut().filter(|t| t.vault_or(window) == vault) {
            tab.files_state.edit_watches.clear();
            panes.extend(tab.pane_grid.panes.values().map(|p| p.id));
        }
        // The tmux listings of this vault's panes: what runs on a host
        // is telemetry too, and a locked screen owes the fleet nothing.
        for pane in panes {
            self.tmux_reset_pane(&pane);
        }
        if scope.dial_mine {
            // A pending keyboard-interactive prompt belongs to an
            // in-flight connect; cancel it cleanly (the engine treats
            // `None` as auth abort). A pending host-key prompt is a
            // security dialog for an in-flight backgrounded connect;
            // reject it (safe default) rather than leaving it rendered
            // over the lock screen. Mirrors SshHostKeyReject.
            if self.pending_kbi_prompt.take().is_some() {
                self.kbi_inputs.clear();
                if let Some(ref tx) = self.kbi_response_tx {
                    let _ = tx.try_send(None);
                }
            }
            if self.pending_host_key.take().is_some()
                && let Some(tx) = self.active_host_key_tx.take()
            {
                let _ = tx.try_send(false);
            }
            // A desktop's certificate question goes with the lock, refused:
            // nothing is pinned behind the lock screen.
            if self.pending_rdp_certificate.is_some() {
                let _ = self.answer_rdp_certificate(false, false);
            }
            // A command proxy waiting for its go-ahead runs a program on
            // this PC: never behind the lock screen.
            if self.pending_proxy_command.take().is_some()
                && let Some(tx) = self.active_proxy_command_tx.take()
            {
                let _ = tx.try_send(false);
            }
            self.pending_legacy_algo = None;
            // A power request still asked goes with the lock, unsent.
            self.pending_desktop_power = None;
            self.pending_kbi_quick = None;
            // A parked identity/key switch must not fire a reconnect
            // behind the lock screen.
            self.pending_auth_switch = None;
        }
    }
}

