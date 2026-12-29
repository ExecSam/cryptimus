//! What shows, or stays on disk, outside the window while a vault is locked.
//!
//! The lock screen covers the window. It does not cover the taskbar, the
//! tray menu, the notification history, the clipboard, or the plain files
//! other programs were handed. Those are taken care of here, through four
//! hooks the lock, the unlock, the exit and the boot call:
//!
//! - [`on_lock`], FIRST thing in a lock, while the vault still has its key;
//! - [`on_unlock`], at the end of an unlock;
//! - [`on_exit`], on every real exit (not a hide to the tray). It waits for
//!   files still being sealed, at most [`EXIT_WAIT`];
//! - [`on_boot_sweep`], before the first vault opens.
//!
//! The rule for anything drawn outside the window is one function,
//! [`shown`]: only a vault that is open names a host there.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use iced::Task;
use sha2::Digest as _;
use uuid::Uuid;

use crate::app::{Message, Oryxis};
use crate::messages::SftpMessage;
use crate::state::VaultState;
use crate::vault_slots::OpenVault;

/// Whether `v` may name anything outside the window. `locking` is a vault on
/// its way to the lock screen: locked already as far as this goes.
pub(crate) fn shown(v: &OpenVault, locking: Option<Uuid>) -> bool {
    v.vault_ui.state == VaultState::Unlocked && locking != Some(v.id)
}

/// The vault in the fields is locking. Call it before the key goes and
/// before the lists are cleared: an edit nobody sent yet is sealed with that
/// key, and stays in the clear without it (`edit_copies`). Does nothing for
/// a vault with no master password, which cannot lock.
pub(crate) fn on_lock(app: &mut Oryxis) {
    if !app.vaults.cur().vault_ui.has_user_password {
        return;
    }
    let vault = app.vaults.current_id();
    // A download still running for this vault would finish behind the lock.
    let fetches = std::mem::take(&mut app.edit_fetches);
    app.edit_fetches =
        fetches.into_iter().filter(|f| app.vault_of_fetch(f).is_some_and(|v| v != vault)).collect();
    app.close_files(app.vaults.cur());
    // Its save dialog may still be up, and is not listened to any more.
    app.gif_export.running = false;
    if let Some(key) = seal_key_of(app.vaults.cur()) {
        seal_waiting(vault, key);
        app.zmodem_swept.remove(&vault);
    }
    if !app.vaults.all().any(|v| shown(v, Some(vault))) {
        crate::edit_copies::clear_scratch();
    }
    // The login staged for a desktop client, before its own timer.
    crate::remote_desktop::sweep_stale_credentials();
    CLEAR_CLIPBOARD.store(true, Ordering::Relaxed);
    crate::util::clear_os_notifications();
    app.refresh_outside(Some(vault));
}

/// The vault in the fields just opened: what its last lock sealed comes
/// back, and edits nobody watches any more are offered as files.
pub(crate) fn on_unlock(app: &mut Oryxis) {
    let vault = app.vaults.current_id();
    crate::zmodem_delivery::unlock(vault);
    let known = known_vaults(app.vaults.all().map(|v| v.id));
    let protected = app.vaults.cur().vault_ui.has_user_password;
    let keys = app.vaults.cur().store.as_ref().map(files_keys).unwrap_or_default();
    if let Some(now) = keys.first() {
        crate::edit_copies::leave_seal_key(vault, protected.then(|| now.seal_key()));
        let configs_left = app.open_kubeconfigs(&keys, &known);
        let back = crate::edit_copies::open_vault(vault, &keys, &known);
        for (session, owner) in back.watches {
            app.rewatch_edit(session, owner);
        }
        if back.unsent > 0 && app.error_dialog.is_none() {
            app.offer_kept_edits(vault);
        }
        if back.unread > 0 {
            let said = crate::i18n::t("kept_edits_unread").replacen("{n}", &back.unread.to_string(), 1);
            app.set_toast_secs(said, 10);
        }
        // The downloads are not back yet: `forget_old_keys` when they are.
        app.vaults.cur_mut().old_keys_needed = configs_left > 0 || back.left > 0;
    }
    app.refresh_outside(None);
}

/// The downloads of the acting vault came back: let go of the keys from
/// before its password was changed, once every file beside it is open or
/// sealed under the key of now.
pub(crate) fn forget_old_keys(app: &Oryxis) {
    let v = app.vaults.cur();
    let (Some(store), Some(root)) = (&v.store, crate::zmodem_delivery::staging_root()) else {
        return;
    };
    if v.old_keys_needed
        || store.earlier_files_keys().map_or(true, |keys| keys.is_empty())
        // A lock's worker may still be at it, under an old key.
        || !crate::zmodem_delivery::settle(Duration::ZERO)
        || !crate::zmodem_delivery::none_sealed(&root, v.id)
    {
        return;
    }
    if let Err(e) = store.forget_earlier_files_keys() {
        tracing::warn!("the keys of before the password change stay: {e}");
    }
}

/// What vault `v`, if it is open and has a password, seals its files with.
fn seal_key_of(v: &OpenVault) -> Option<oryxis_vault::SealKey> {
    let store = v.store.as_ref().filter(|_| v.vault_ui.has_user_password)?;
    Some(store.local_files_key().ok()?.seal_key())
}

/// Seal the downloads of vault `vault` that wait for a folder, on their
/// worker, and take away what a kill left half done. One whose folder dialog
/// is still up is among them; one still received follows when it ends.
pub(crate) fn seal_waiting(vault: Uuid, key: oryxis_vault::SealKey) {
    if let Some(root) = crate::zmodem_delivery::staging_root() {
        crate::zmodem_delivery::lock(vault, key);
        crate::zmodem_delivery::let_go(&crate::zmodem_delivery::staging_of(&root, vault));
        crate::zmodem_delivery::in_turn(move || {
            crate::zmodem_delivery::seal_staging(&root, vault, &key);
            crate::zmodem_delivery::drop_unfinished(&root);
        });
    }
}

/// Every vault a waiting download may be of: those in the list, and `open`.
pub(crate) fn known_vaults(open: impl Iterator<Item = Uuid>) -> Vec<Uuid> {
    let listed = oryxis_vault::device::installed().map(|d| d.vaults()).unwrap_or_default();
    let mut known: Vec<Uuid> = listed.into_iter().map(|e| e.id).chain(open).collect();
    known.sort();
    known.dedup();
    known
}

/// Vault `vault` is deleted: so are the files it had sealed beside it, and
/// nothing of another vault. Its downloads that wait in the clear are
/// offered with those of the next vault that opens.
pub(crate) fn on_deleted(vault: Uuid) {
    crate::zmodem_delivery::unlock(vault);
    crate::edit_copies::forget_vault(vault);
    if let Some(dir) = crate::kubeconfig_file::dir() {
        crate::kubeconfig_file::drop_sealed(&dir, vault);
    }
    if let Some(root) = crate::zmodem_delivery::staging_root() {
        // After the lock that came first.
        crate::zmodem_delivery::in_turn(move || crate::zmodem_delivery::drop_sealed(&root, vault));
    }
}

/// What opens the files kept beside an open vault: its key of now, then
/// those from before its password was set or changed.
pub(crate) fn files_keys(store: &oryxis_vault::VaultStore) -> Vec<oryxis_vault::EphemeralKey> {
    let earlier = store.earlier_files_keys().unwrap_or_else(|e| {
        tracing::warn!("the earlier keys of the files beside the vault do not read: {e}");
        Vec::new()
    });
    store.local_files_key().into_iter().chain(earlier).collect()
}

/// How long the exit waits for downloads being sealed. A very large one may
/// need longer: it stays as it is, and the next start seals it before the
/// vault opens ([`on_boot_sweep`]).
const EXIT_WAIT: Duration = Duration::from_secs(15);

/// The process is about to end, by whatever door. Synchronous and safe to
/// run twice: the renderer relaunch leaves through `process::exit`.
pub(crate) fn on_exit(app: &Oryxis) {
    crate::zmodem_delivery::set_leaving(true);
    for v in app.vaults.all() {
        app.close_files(v);
        // A locked one again: a transfer may have held its folder then.
        if let Some(key) = seal_key_of(v).or_else(|| crate::edit_copies::seal_key_left(v.id)) {
            seal_waiting(v.id, key);
        }
    }
    if !crate::zmodem_delivery::settle(EXIT_WAIT) {
        tracing::warn!("received files were still being sealed at the exit; the next start finishes");
    }
    crate::zmodem_delivery::set_leaving(false);
    crate::edit_copies::clear_scratch();
    crate::dispatch_git_sync::sweep_clones(true);
    crate::remote_desktop::sweep_stale_credentials();
    crate::tray_ipc::Child::unregister();
}

/// What seals the files of listed vault `vault` that has no password, and so
/// leaves no key for it. Opens it, on a worker.
fn seal_key_without_password(vault: Uuid) -> Option<oryxis_vault::SealKey> {
    use oryxis_vault::device::{vault_file_kind, VaultFileKind};
    let device = oryxis_vault::device::installed()?;
    let path = device.resolve(&device.entry(vault)?);
    // Opening one that is not there would make it.
    if vault_file_kind(&path) != VaultFileKind::Plain {
        return None;
    }
    let mut store = oryxis_vault::VaultStore::open(&path).ok()?;
    store.open_without_password().ok()?;
    Some(store.local_files_key().ok()?.seal_key())
}

/// What a process that is gone left in the clear. `vault` is the one this
/// start opens, and `open` whether it is open already: its files are back
/// then, whatever key a password that is gone by now left behind.
pub(crate) fn on_boot_sweep(vault: Uuid, open: bool) {
    let known = known_vaults(std::iter::once(vault));
    crate::edit_copies::sweep_left_behind(&known);
    crate::dispatch_git_sync::sweep_clones(false);
    // Another process may be using what is not this vault's.
    let alone = !crate::tray_ipc::any_live_instance();
    let sealing = known.iter().filter(|v| if **v == vault { !open } else { alone });
    let mut keys: Vec<_> = sealing.filter_map(|v| Some((*v, crate::edit_copies::seal_key_left(*v)?))).collect();
    for (vault, key) in &keys {
        seal_waiting(*vault, *key);
    }
    if let Some(root) = crate::zmodem_delivery::staging_root() {
        // A vault that opens without a password is offered them right away.
        let locked = keys.iter().any(|(v, _)| *v == vault);
        crate::zmodem_delivery::in_turn(move || {
            if locked && !crate::zmodem_delivery::unowned_dirs(&root, &known).is_empty() {
                // They may be of a vault without a password just as well.
                let others = known.iter().filter(|v| keys.iter().all(|(of, _)| of != *v));
                let more: Vec<_> = others.filter_map(|v| Some((*v, seal_key_without_password(*v)?))).collect();
                keys.extend(more);
                crate::zmodem_delivery::seal_unowned(&root, &known, &keys);
            }
            crate::zmodem_delivery::drop_unfinished(&root);
        });
    }
    if !alone {
        return;
    }
    if let Some(dir) = crate::kubeconfig_file::dir() {
        crate::kubeconfig_file::drop_left_behind(&dir);
    }
}

/// A secret the app put on the clipboard itself, by its hash: the lock takes
/// it back if it is still there, and leaves anything else alone.
static COPIED_SECRET: Mutex<Option<[u8; 32]>> = Mutex::new(None);
static CLEAR_CLIPBOARD: AtomicBool = AtomicBool::new(false);
/// Whether any vault is open, for the terminal's clipboard requests, which
/// are served without the app at hand.
static ANY_OPEN: AtomicBool = AtomicBool::new(true);

fn digest(text: &str) -> [u8; 32] {
    sha2::Sha256::digest(text.as_bytes()).into()
}

fn copied_secret() -> std::sync::MutexGuard<'static, Option<[u8; 32]>> {
    COPIED_SECRET.lock().unwrap_or_else(|e| e.into_inner())
}

/// `text`, about to go to the clipboard, is a password or a token.
pub(crate) fn note_secret_copied(text: &str) {
    *copied_secret() = Some(digest(text));
}

/// Take the copied secret off the clipboard when a lock asked for it.
/// Through the runtime like every clipboard access, so it runs with the
/// next batch of requests (`serve_terminal_clipboard_requests`) rather than
/// inside [`on_lock`].
pub(crate) fn clear_copied_secret() -> Option<Task<Message>> {
    if !CLEAR_CLIPBOARD.swap(false, Ordering::Relaxed) {
        return None;
    }
    let secret = copied_secret().take()?;
    Some(iced::clipboard::read_text().then(move |now| {
        if now.is_ok_and(|text| digest(&text) == secret) {
            iced::clipboard::write(String::new()).discard()
        } else {
            Task::none()
        }
    }))
}

/// Whether a remote may read or write this machine's clipboard: not while
/// every vault is locked (OSC 52, a session still running behind the lock).
pub(crate) fn clipboard_open() -> bool {
    ANY_OPEN.load(Ordering::Relaxed)
}

impl Oryxis {
    /// Whether vault `vault` may name anything outside the window.
    pub(crate) fn vault_shown_outside(&self, vault: Uuid) -> bool {
        self.vaults.all().any(|v| v.id == vault && shown(v, None))
    }

    /// [`Self::vault_shown_outside`] for a tab, by the vault it is stamped
    /// with.
    pub(crate) fn tab_shown_outside(&self, vault: Option<Uuid>, locking: Option<Uuid>) -> bool {
        let vault = vault.unwrap_or(self.vaults.window_id());
        self.vaults.all().any(|v| v.id == vault && shown(v, locking))
    }

    /// What code without the app at hand has to know, once per `update`:
    /// whether the clipboard is open to a remote, and the names the debug
    /// log keeps out.
    pub(crate) fn note_outside_state(&self) {
        ANY_OPEN.store(self.vaults.all().any(|v| shown(v, None)), Ordering::Relaxed);
        if crate::logging::is_enabled() {
            self.note_private_names();
        }
    }

    /// Hand the debug log the names to keep out, when the hosts changed.
    fn note_private_names(&self) {
        use std::hash::{Hash as _, Hasher as _};
        static SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut names: Vec<&str> = Vec::new();
        for v in self.vaults.all() {
            for c in v.connections.iter().chain(v.quick_connects.values().map(|q| &q.conn)) {
                names.extend([c.label.as_str(), &c.hostname]);
                names.extend(c.username.as_deref());
                if let Some(proxy) = &c.proxy {
                    names.push(&proxy.host);
                    names.extend(proxy.username.as_deref());
                }
            }
            for p in &v.proxy_identities {
                names.extend([p.label.as_str(), &p.host]);
                names.extend(p.username.as_deref());
            }
            names.extend(v.identities.iter().filter_map(|i| i.username.as_deref()));
            for rule in &v.port_forward_rules {
                names.extend([rule.label.as_str(), &rule.target_host]);
            }
            names.extend(v.cloud_profiles.iter().map(|p| p.label.as_str()));
        }
        // Every machine has these, and a log without them reads worse.
        names.retain(|n| !matches!(*n, "localhost" | "127.0.0.1" | "::1"));
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        names.hash(&mut hash);
        let endpoints = || {
            let profiles = self.vaults.all().flat_map(|v| &v.cloud_profiles);
            profiles.flat_map(|p| cloud_names(&p.config))
        };
        endpoints().for_each(|e| e.hash(&mut hash));
        if SEEN.swap(hash.finish(), Ordering::Relaxed) != hash.finish() {
            crate::logging::add_private_names(names.into_iter().map(str::to_owned).chain(endpoints()));
        }
    }

    /// This process's row in the instance registry is a plain file: with a
    /// protected vault open it names nothing, unlocked or not.
    pub(crate) fn note_ipc_privacy(&mut self) {
        let private = self
            .vaults
            .all()
            .any(|v| v.vault_ui.has_user_password || v.vault_ui.state != VaultState::Unlocked);
        if crate::tray_ipc::Child::set_private(private) {
            self.ipc_state_signature = 0;
        }
    }

    /// Bring everything drawn outside the window up to date now, rather than
    /// on the next tray tick.
    fn refresh_outside(&mut self, locking: Option<Uuid>) {
        self.note_ipc_privacy();
        self.broadcast_ipc_state_if_child();
        #[cfg(target_os = "windows")]
        {
            self.refresh_tray_menu(locking);
            self.refresh_jumplist(locking);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = locking;
    }

    /// The vault an Open / Edit download is for, by the surface showing it.
    fn vault_of_fetch(&self, fetch: &crate::state::EditFetch) -> Option<Uuid> {
        use crate::state::EditFetchSurface;
        match fetch.surface? {
            EditFetchSurface::Sftp(tab) => self.vault_of_tab(tab),
            EditFetchSurface::SidebarFiles(pane) => self.pane_tab_index(pane).and_then(|i| self.tabs[i].vault),
        }
    }

    /// Leave none of `v`'s plain files behind: the local copies of remote
    /// files being edited and, for a vault with a master password, the
    /// managed kubeconfigs, which hold a credential.
    pub(crate) fn close_files(&self, v: &OpenVault) {
        let key = v.store.as_ref().and_then(|s| s.local_files_key().ok()).map(|k| k.seal_key());
        crate::edit_copies::close_vault(v.id, key.as_ref());
        if v.vault_ui.has_user_password
            && let Some(key) = key
        {
            self.close_kubeconfigs(v, &key);
        }
    }

    /// Leave only a sealed copy of each of `v`'s managed kubeconfigs.
    pub(crate) fn close_kubeconfigs(&self, v: &OpenVault, key: &oryxis_vault::SealKey) {
        if let (Some(dir), Some(files)) = (crate::kubeconfig_file::dir(), kubeconfigs_of(v)) {
            crate::kubeconfig_file::close(&dir, v.id, &files, key);
        }
    }

    /// Bring back the managed kubeconfigs of the vault that just opened and,
    /// when it has a password, leave each with a sealed copy under the key
    /// of now. Answers how many sealed copies that key does not open.
    fn open_kubeconfigs(&self, keys: &[oryxis_vault::EphemeralKey], known: &[Uuid]) -> usize {
        let v = self.vaults.cur();
        let (Some(dir), Some(files)) = (crate::kubeconfig_file::dir(), kubeconfigs_of(v)) else {
            return usize::MAX;
        };
        crate::kubeconfig_file::adopt_sealed(&dir, v.id, known, keys);
        crate::kubeconfig_file::unseal(&dir, v.id, &files, keys, v.vault_ui.has_user_password);
        self.keep_kubeconfigs_sealed();
        crate::kubeconfig_file::not_opened_by(&dir, v.id, &keys[..1])
    }

    /// The acting vault's managed kubeconfigs changed: so do their sealed
    /// copies.
    pub(crate) fn keep_kubeconfigs_sealed(&self) {
        let v = self.vaults.cur();
        if v.vault_ui.has_user_password
            && let Some(key) = v.store.as_ref().and_then(|s| s.local_files_key().ok())
            && let (Some(dir), Some(files)) = (crate::kubeconfig_file::dir(), kubeconfigs_of(v))
        {
            crate::kubeconfig_file::keep_sealed(&dir, v.id, &files, &key.seal_key());
        }
    }

    /// Say which edits a lock (or an exit, or a crash) kept, and offer to
    /// save them. Dismissed, they stay kept and are offered again with the
    /// next unlock.
    fn offer_kept_edits(&mut self, vault: Uuid) {
        const NAMED: usize = 6;
        let names = crate::edit_copies::unsent_names(vault);
        let mut list = names.iter().take(NAMED).map(|n| format!("- {n}")).collect::<Vec<_>>().join("\n");
        if names.len() > NAMED {
            list.push_str("\n- \u{2026}");
        }
        self.error_dialog = Some(crate::state::ErrorDialog {
            title: crate::i18n::t("kept_edits_title").to_string(),
            body: crate::i18n::t("kept_edits_body").replacen("{files}", &list, 1),
            link: None,
            action: Some(crate::state::ErrorDialogAction {
                label: crate::i18n::t("kept_edits_save").to_string(),
                message: Box::new(Message::Sftp(SftpMessage::SftpKeptEditsSave(vault))),
                danger: false,
            }),
        });
    }

    /// The "Save copies" button, then the folder it asked for.
    pub(crate) fn save_kept_edits(&mut self, vault: Uuid, to: Option<std::path::PathBuf>) -> Task<Message> {
        let Some(to) = to else {
            return Task::none();
        };
        // The vault may have locked behind the folder picker: the copies are
        // sealed again and wait for the next unlock.
        if !self.vault_shown_outside(vault) {
            return Task::none();
        }
        let said = match crate::edit_copies::save_unsent(vault, &to) {
            Ok(n) => crate::i18n::t("kept_edits_saved").replacen("{n}", &n.to_string(), 1),
            Err(e) => format!("{}: {e}", crate::i18n::t("kept_edits_failed")),
        };
        self.show_toast_secs(said, 6)
    }
}

/// The managed kubeconfigs the accounts of `v` point at, from its store:
/// the list in memory may be gone already, or not be there yet.
fn kubeconfigs_of(v: &OpenVault) -> Option<std::collections::HashSet<std::path::PathBuf>> {
    let profiles = v.store.as_ref()?.list_cloud_profiles().ok()?;
    Some(crate::kubeconfig_file::referenced_paths(&profiles))
}

/// What names a place or a person in a cloud account's settings (JSON):
/// its addresses, files and mail names, not words such as a region.
fn cloud_names(config: &str) -> Vec<String> {
    let settings: serde_json::Map<String, serde_json::Value> = serde_json::from_str(config).unwrap_or_default();
    let texts = settings.into_values().filter_map(|v| v.as_str().map(str::to_owned));
    let mut names: Vec<String> = texts.filter(|v| v.contains(['.', ':', '@'])).collect();
    // An address is quoted without its scheme, too.
    let bare: Vec<String> = names
        .iter()
        .filter_map(|n| n.split_once("://"))
        .filter_map(|(_, rest)| rest.split(['/', ':']).next().map(str::to_owned))
        .collect();
    names.extend(bare);
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(state: VaultState) -> OpenVault {
        let mut v = OpenVault::new(Uuid::new_v4(), None);
        v.vault_ui.state = state;
        v
    }

    #[test]
    fn only_an_open_vault_is_named_outside() {
        let open = vault(VaultState::Unlocked);
        assert!(shown(&open, None));
        assert!(shown(&open, Some(Uuid::new_v4())), "another vault's lock hides this one");
        assert!(!shown(&open, Some(open.id)), "a vault still named while it locks");
        for state in [VaultState::Locked, VaultState::NeedSetup] {
            assert!(!shown(&vault(state), None));
        }
    }

    #[test]
    fn the_copied_secret_is_forgotten_once_a_lock_took_it() {
        // No lock yet: nothing to clear, the secret stays remembered.
        note_secret_copied("a copied secret");
        assert!(clear_copied_secret().is_none());
        assert_eq!(*copied_secret(), Some(digest("a copied secret")));
        CLEAR_CLIPBOARD.store(true, Ordering::Relaxed);
        assert!(clear_copied_secret().is_some());
        assert!(copied_secret().is_none());
        // A lock with nothing copied leaves the clipboard alone.
        CLEAR_CLIPBOARD.store(true, Ordering::Relaxed);
        assert!(clear_copied_secret().is_none());
    }
}
