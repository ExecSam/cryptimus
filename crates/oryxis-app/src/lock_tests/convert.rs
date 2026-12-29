//! The vault's file going from plain to encrypted and back under the
//! running app (`dispatch_vault::convert`), and what the app says when the
//! file, or the key file beside it, cannot be used.

use std::path::PathBuf;

use oryxis_core::models::group::Group;
use oryxis_core::models::log_entry::{LogEntry, LogEvent};
use oryxis_core::models::snippet::Snippet;
use oryxis_vault::device::{vault_file_kind, VaultFileKind};
use oryxis_vault::VaultError;

use super::*;
use crate::state::VaultDialogMode;

/// In everything a row of these tests says that must not be readable.
pub(super) const MARK: &str = "zqxMARK";

/// A vault as a build before encrypted files left it: a password, and the
/// names in the clear.
pub(super) fn old_vault(path: &Path) -> Connection {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let store = oryxis_vault::store::old_password_vault(path, PASSWORD);
    fill(&store)
}

fn fill(store: &VaultStore) -> Connection {
    store.save_group(&Group::new(format!("{MARK} folder"))).unwrap();
    let mut conn = Connection::new(format!("{MARK} host"), format!("{MARK}.example.com"));
    conn.notes = Some(format!("{MARK} note"));
    store.save_connection(&conn, Some("zqxMARK secret")).unwrap();
    store.save_snippet(&Snippet::new(format!("{MARK} snippet"), format!("echo {MARK}"))).unwrap();
    store.record_command(&conn.id, &format!("cat {MARK}")).unwrap();
    store.add_log(&LogEntry::new(&conn.label, &conn.hostname, LogEvent::Connected, &format!("{MARK} log"))).unwrap();
    let log = Uuid::new_v4();
    store.create_session_log(&log, &conn.id, &conn.label).unwrap();
    store.append_session_data(&log, format!("{MARK} output").as_bytes(), None, false).unwrap();
    conn
}

/// Every file under `dir` with [`MARK`] in it, as UTF-8 or UTF-16.
pub(super) fn readable(dir: &Path) -> Vec<PathBuf> {
    let wide: Vec<u8> = MARK.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let (mut found, mut dirs) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
            if has(MARK.as_bytes()) || has(&wide) {
                found.push(path);
            }
        }
    }
    found
}

fn marked_locked(app: &Oryxis) -> bool {
    let device = oryxis_vault::device::installed().unwrap();
    oryxis_vault::change_notice::is_marked_locked(&oryxis_vault::change_notice::lock_marker(
        device.dir(),
        app.vaults.current_id(),
    ))
}

fn sealed(path: &Path) -> bool {
    vault_file_kind(path) == VaultFileKind::Sealed
}

/// Run `task` until the vault's file is converted, and hand the app the
/// news.
pub(super) fn converted(app: &mut Oryxis, task: Task<Message>) -> Task<Message> {
    let done = conversion(task);
    app.update(done)
}

/// Run `task` until the vault's file is converted. Answers the news.
pub(super) fn conversion(task: Task<Message>) -> Message {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        panic!("nothing was started");
    };
    tokio::runtime::Handle::current().block_on(async {
        while let Some(action) = tokio::time::timeout(Duration::from_secs(60), stream.next()).await.unwrap() {
            if let iced_runtime::Action::Output(m) = action
                && format!("{m:?}").contains("VaultConverted")
            {
                return m;
            }
        }
        panic!("the conversion never answered");
    })
}

pub(super) fn start_unlock(app: &mut Oryxis) -> Task<Message> {
    vault(app, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
    app.update(Message::Vault(VaultMessage::VaultUnlock))
}

/// The set-password form, calibration skipped.
pub(super) fn set_password(app: &mut Oryxis, op: crate::state::VaultPwOp) -> Task<Message> {
    app.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(PASSWORD.into());
    app.update(Message::Vault(VaultMessage::VaultKdfCalibrated(op, oryxis_vault::KdfParams::DEFAULT)))
}

#[test]
fn an_old_vault_is_encrypted_at_its_first_unlock() {
    own_process("convert::an_old_vault_is_encrypted_at_its_first_unlock", |home| {
        let conn = old_vault(&vault_file());
        assert_eq!(readable(home), [vault_file()], "or this test proves nothing");
        let (mut app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Locked);
        assert!(marked_locked(&app), "locked at the start is locked for the MCP server too");

        let task = start_unlock(&mut app);
        assert_eq!(state(&app), VaultState::Converting);
        let _ = app.view();
        // Nothing reaches it, and nothing of it is there to be reached.
        for message in [
            Message::Vault(VaultMessage::VaultSkipPassword),
            Message::Vault(VaultMessage::VaultUnlock),
            Message::Vault(VaultMessage::VaultDestroy),
            Message::Vault(VaultMessage::RetryVaultOpen),
            Message::Ssh(SshMessage::ConnectSavedHost(conn.id)),
        ] {
            let _ = app.update(message);
            assert_eq!(state(&app), VaultState::Converting);
        }
        assert!(app.vaults.cur().connections.is_empty() && app.vaults.cur().store.is_none());

        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
        assert_eq!(app.vaults.cur().vault_ui.not_sealed, None);
        assert!(!marked_locked(&app));
        assert!(sealed(&vault_file()));
        let ov = app.vaults.cur();
        assert_eq!(ov.connections[0].id, conn.id);
        assert_eq!(ov.connections[0].notes, conn.notes);
        assert!(ov.snippets.iter().any(|s| s.label.starts_with(MARK)));
        let store = ov.store.as_ref().unwrap();
        assert_eq!(store.get_connection_password(&conn.id).unwrap().as_deref(), Some("zqxMARK secret"));
        let _ = app.view();
        assert_eq!(readable(home), Vec::<PathBuf>::new());

        vault(&mut app, VaultMessage::SoftLockVault);
        assert!(marked_locked(&app));
        assert_eq!(readable(home), Vec::<PathBuf>::new());
        // The second unlock has nothing left to convert.
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(app.vaults.cur().connections[0].id, conn.id);
    });
}

/// The whole data folder, after both locks, with one of everything in it.
#[test]
fn a_locked_vault_leaves_nothing_readable_on_disk() {
    own_process("convert::a_locked_vault_leaves_nothing_readable_on_disk", |home| {
        let (mut app, _) = unlocked_app();
        let conn = fill(app.vaults.cur().store.as_ref().unwrap());
        app.load_data_from_vault();
        app.vaults.cur_mut().prefs.connection_history = true;
        let owner = app.vaults.current_id();
        let (pane, _session, _peer) = open_tab(&mut app, &conn.label, Some(owner));
        let log = Uuid::new_v4();
        app.vaults.cur().store.as_ref().unwrap().create_session_log(&log, &conn.id, &conn.label).unwrap();
        app.term_by_id_mut(pane).unwrap().start_session_log(log);
        let _ = output(&mut app, pane, format!("{MARK} before\r\n").as_bytes());
        vault(&mut app, VaultMessage::SoftLockVault);
        assert_eq!(readable(home), Vec::<PathBuf>::new());
        // What the session says behind the lock screen goes to the spool.
        let _ = output(&mut app, pane, format!("{MARK} behind\r\n").repeat(5000).as_bytes());
        let _ = app.update(Message::ForPane(pane, Box::new(Message::Ssh(SshMessage::SshDisconnected(pane)))));
        assert_eq!(readable(home), Vec::<PathBuf>::new());

        unlock(&mut app);
        assert!(app.vaults.cur().connections.iter().any(|c| c.id == conn.id));
        let data = app.vaults.cur().store.as_ref().unwrap().get_session_data(&log).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&data).contains("zqxMARK behind"));
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(readable(home), Vec::<PathBuf>::new());
    });
}

#[test]
fn a_lock_during_the_encryption_waits_for_it() {
    own_process("convert::a_lock_during_the_encryption_waits_for_it", |home| {
        old_vault(&vault_file());
        let (mut app, _) = Oryxis::boot();
        let task = start_unlock(&mut app);
        vault(&mut app, VaultMessage::LockVault);
        vault(&mut app, VaultMessage::SoftLockVault);
        assert_eq!(state(&app), VaultState::Converting);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Locked);
        assert!(app.vaults.cur().connections.is_empty());
        assert!(marked_locked(&app) && sealed(&vault_file()));
        assert_eq!(readable(home), Vec::<PathBuf>::new());
        unlock(&mut app);
        assert_eq!(app.vaults.cur().connections.len(), 1);
    });
}

/// Another program with the file open: the vault opens all the same, says
/// that it is not encrypted, and is at the next unlock.
#[test]
fn a_vault_open_elsewhere_works_and_says_it_is_not_encrypted() {
    own_process("convert::a_vault_open_elsewhere_works_and_says_it_is_not_encrypted", |_| {
        old_vault(&vault_file());
        let mut other = VaultStore::open(vault_file()).unwrap();
        other.unlock(PASSWORD).unwrap();
        let (mut app, _) = Oryxis::boot();
        for _ in 0..2 {
            let task = start_unlock(&mut app);
            let _ = converted(&mut app, task);
            assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
            assert_eq!(app.vaults.cur().connections.len(), 1);
            assert!(app.vaults.cur().vault_ui.not_sealed.as_ref().is_some_and(|why| !why.is_empty()));
            assert!(app.view_not_sealed_bar().is_some());
            assert!(!sealed(&vault_file()));
            let _ = app.view();
            vault(&mut app, VaultMessage::SoftLockVault);
            assert!(app.view_not_sealed_bar().is_none(), "the lock screen says nothing about the vault");
        }
        drop(other);
        let task = start_unlock(&mut app);
        let _ = converted(&mut app, task);
        assert!(sealed(&vault_file()));
        assert!(app.view_not_sealed_bar().is_none());
    });
}

#[test]
fn a_new_vaults_password_is_set_before_anything_is_in_it() {
    own_process("convert::a_new_vaults_password_is_set_before_anything_is_in_it", |_| {
        let (mut app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::NeedSetup);
        // Nine characters, of more than one byte each.
        vault(&mut app, VaultMessage::VaultPasswordChanged("ééééééééé".to_string().into()));
        vault(&mut app, VaultMessage::VaultSetup);
        assert!(app.vaults.cur().vault_ui.error.is_some() && !app.vaults.cur().vault_ui.calibrating);

        app.vaults.cur_mut().pending_settings = vec![("app_theme".into(), "Nord".into())];
        let task = set_password(&mut app, crate::state::VaultPwOp::FirstSetup);
        assert_eq!(state(&app), VaultState::Converting);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
        assert!(app.vaults.cur().vault_ui.has_user_password);
        assert!(sealed(&vault_file()));
        let store = app.vaults.cur().store.as_ref().unwrap();
        assert_eq!(store.get_setting("app_theme").unwrap().as_deref(), Some("Nord"));
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(state(&app), VaultState::Locked);
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
    });
}

/// A password on a vault that had none, then off again, with a session
/// that lives through both and an edited remote file that stays the user's.
#[test]
fn a_first_password_and_its_removal_keep_the_sessions_and_the_data() {
    own_process("convert::a_first_password_and_its_removal_keep_the_sessions_and_the_data", |home| {
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultSkipPassword);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert!(!marked_locked(&app));
        let conn = fill(app.vaults.cur().store.as_ref().unwrap());
        app.load_data_from_vault();
        let owner = app.vaults.current_id();
        let (pane, session, _peer) = open_tab(&mut app, &conn.label, Some(owner));

        let task = set_password(&mut app, crate::state::VaultPwOp::SetUser);
        assert_eq!(state(&app), VaultState::Converting);
        assert!(marked_locked(&app), "the MCP server lets go of the file");
        let _ = output(&mut app, pane, b"while converting\r\n");
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
        assert!(app.vaults.cur().vault_ui.has_user_password && !marked_locked(&app));
        assert_eq!(app.vaults.cur().connections[0].id, conn.id);
        assert!(session.is_alive() && screen_has(&app, pane, "while converting"));
        assert!(sealed(&vault_file()));
        assert_eq!(readable(home), Vec::<PathBuf>::new());

        vault(&mut app, VaultMessage::VaultCurrentPasswordChanged(PASSWORD.to_string().into()));
        let task = app.update(Message::Vault(VaultMessage::ConfirmRemoveVaultPassword));
        assert_eq!(state(&app), VaultState::Converting);
        let _ = app.view();
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert!(!app.vaults.cur().vault_ui.has_user_password && !marked_locked(&app));
        assert_eq!(app.vaults.cur().connections[0].id, conn.id);
        assert!(session.is_alive());
        assert_eq!(vault_file_kind(&vault_file()), VaultFileKind::Plain);
        // Boots without a password, as it was before it had one.
        drop(app);
        let (app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(app.vaults.cur().connections.len(), 1);
    });
}

/// Without its key file an encrypted vault is neither new nor damaged, and
/// nothing offers to make another in its place.
#[test]
fn a_missing_key_file_is_asked_for_and_nothing_is_replaced() {
    own_process("convert::a_missing_key_file_is_asked_for_and_nothing_is_replaced", |home| {
        make_vault(&vault_file(), "web-01");
        let key = home.join("vault.db.key");
        let key = if key.is_file() { key } else { PathBuf::from(format!("{}.key", vault_file().display())) };
        let backup = PathBuf::from(format!("{}.bak", key.display()));
        let bytes = std::fs::read(&key).unwrap();
        let file = std::fs::read(vault_file()).unwrap();
        std::fs::remove_file(&key).unwrap();
        std::fs::remove_file(&backup).unwrap();

        let (mut app, _) = Oryxis::boot();
        let ui = &app.vaults.cur().vault_ui;
        assert_eq!(ui.state, VaultState::Loading);
        assert!(ui.open_files_lost && !ui.open_corrupt && ui.open_error.is_some());
        let _ = app.view();
        for message in [VaultMessage::VaultSkipPassword, VaultMessage::VaultSetup, VaultMessage::VaultDestroy, VaultMessage::RebuildDamagedVault] {
            vault(&mut app, message);
            assert_eq!(state(&app), VaultState::Loading);
        }
        vault(&mut app, VaultMessage::RetryVaultOpen);
        assert!(app.vaults.cur().vault_ui.open_files_lost);
        assert!(std::fs::read(vault_file()).unwrap() == file, "the vault was touched");
        assert!(!key.exists());

        std::fs::write(&key, bytes).unwrap();
        vault(&mut app, VaultMessage::RetryVaultOpen);
        assert_eq!(state(&app), VaultState::Locked);
        // Gone again behind the lock screen, and the vault with it.
        std::fs::rename(vault_file(), home.join("aside")).unwrap();
        type_password(&mut app, PASSWORD);
        assert!(app.vaults.cur().vault_ui.open_files_lost, "{:?}", app.vaults.cur().vault_ui.error);
        assert!(!vault_file().exists(), "an empty vault was made in its place");
        std::fs::rename(home.join("aside"), vault_file()).unwrap();
        vault(&mut app, VaultMessage::RetryVaultOpen);
        unlock(&mut app);
        assert_eq!(app.vaults.cur().connections.len(), 1);
    });
}

/// The right password on a damaged file leads to the repair, with the keys
/// it takes; the wrong one is a wrong password.
#[test]
fn a_damaged_encrypted_vault_leads_to_the_repair() {
    own_process("convert::a_damaged_encrypted_vault_leads_to_the_repair", |_| {
        make_vault(&vault_file(), "web-01");
        let mut bytes = std::fs::read(vault_file()).unwrap();
        // The schema's first page: nothing opens past it.
        bytes[2000] ^= 0xff;
        std::fs::write(vault_file(), &bytes).unwrap();
        let (mut app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Locked);
        type_password(&mut app, "not the password");
        assert_eq!(state(&app), VaultState::Locked);
        assert!(app.vaults.cur().damaged_keys.is_none());
        app.vaults.cur_mut().vault_ui.retry_at = None;
        unlock(&mut app);
        let ov = app.vaults.cur();
        assert_eq!(ov.vault_ui.state, VaultState::Loading, "{:?}", ov.vault_ui.error);
        assert!(ov.vault_ui.open_corrupt && ov.damaged_keys.is_some());
        let _ = app.view();
        for answer in yields(app.update(Message::Vault(VaultMessage::RebuildDamagedVault))) {
            let _ = app.update(answer);
        }
        // Nothing can be read past a lost first page, so the repair says
        // so and leaves the file alone (`store::tests::sealing` has one
        // that succeeds with the same keys).
        assert!(matches!(app.vaults.cur().vault_ui.rebuild, crate::state::VaultRebuild::Failed(_)));
        assert!(std::fs::read(vault_file()).unwrap() == bytes);
        let _ = app.view();
    });
}

/// Unencrypted copies are named, kept until the user says so, then gone.
#[test]
fn unencrypted_copies_are_offered_for_deletion() {
    own_process("convert::unencrypted_copies_are_offered_for_deletion", |home| {
        old_vault(&vault_file());
        let copy = PathBuf::from(format!("{}.damaged-20260101-000000", vault_file().display()));
        std::fs::copy(vault_file(), &copy).unwrap();
        let (mut app, _) = Oryxis::boot();
        let task = start_unlock(&mut app);
        let _ = converted(&mut app, task);
        assert_eq!(app.vaults.cur().plain_copies, std::slice::from_ref(&copy));
        let dialog = app.error_dialog.take().expect("the user is told");
        assert!(dialog.body.contains(&copy.display().to_string()));
        assert!(copy.exists());
        let task = app.update(*dialog.action.unwrap().message);
        for message in yields(task) {
            let _ = app.update(message);
        }
        assert!(!copy.exists() && app.vaults.cur().plain_copies.is_empty());
        assert_eq!(readable(home), Vec::<PathBuf>::new());
    });
}

/// A vault made with another one's settings has none of them on disk while
/// it is still plain.
#[test]
fn copied_settings_wait_for_the_new_vaults_password() {
    own_process("convert::copied_settings_wait_for_the_new_vaults_password", |_| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        app.persist_setting("app_theme", MARK);
        let multi = |app: &mut Oryxis, m| {
            let _ = app.update(Message::MultiVault(m));
        };
        multi(&mut app, MultiVaultMessage::ShowNewVault);
        assert!(app.vault_dialog.as_ref().is_some_and(|d| matches!(d.mode, VaultDialogMode::Create)));
        multi(&mut app, MultiVaultMessage::VaultDialogNameChanged("Work".into()));
        multi(&mut app, MultiVaultMessage::NewVaultCopyFromChanged(Some(first)));
        multi(&mut app, MultiVaultMessage::VaultDialogSubmit);
        assert_ne!(app.vaults.current_id(), first, "{:?}", app.vault_dialog.as_ref().and_then(|d| d.error.clone()));
        assert_eq!(state(&app), VaultState::NeedSetup);
        let path = app.vaults.cur().path.clone().unwrap();
        assert_eq!(readable(path.parent().unwrap()), Vec::<PathBuf>::new());
        let task = set_password(&mut app, crate::state::VaultPwOp::FirstSetup);
        let _ = converted(&mut app, task);
        assert_eq!(app.vaults.cur().store.as_ref().unwrap().get_setting("app_theme").unwrap().as_deref(), Some(MARK));
        assert!(sealed(&path));
        assert_eq!(readable(path.parent().unwrap()), Vec::<PathBuf>::new());
    });
}

/// A locked vault cannot say where it syncs: that is not "nowhere", and
/// one answer while it is open is enough.
#[test]
fn a_vault_that_cannot_be_asked_blocks_the_sync_target_until_it_was() {
    own_process("convert::a_vault_that_cannot_be_asked_blocks_the_sync_target_until_it_was", |home| {
        let (mut app, _) = unlocked_app();
        let path = home.join("second").join("vault.db");
        make_vault(&path, "db-01");
        let (entry, _) = oryxis_vault::device::installed().unwrap().register_existing(&path, "Second").unwrap();
        let target = home.join("shared").display().to_string();
        for (key, value) in [("sync_transport", "folder"), ("sync_folder_path", target.as_str())] {
            app.persist_setting(key, value);
        }
        app.load_data_from_vault();
        assert!(app.sync_target_refusal().is_some_and(|why| why.contains("Second")), "nobody asked it yet");

        app.vaults.insert(app.new_open_vault(entry.id, Some(path.clone()), VaultStore::open(&path)));
        let on = |m: VaultMessage| Message::ForVault(entry.id, Box::new(Message::Vault(m)));
        let open_second = |app: &mut Oryxis| {
            let _ = app.update(on(VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into())));
            let _ = app.update(on(VaultMessage::VaultUnlock));
        };
        open_second(&mut app);
        assert_eq!(app.sync_target_refusal(), None);
        let _ = app.update(on(VaultMessage::LockVault));
        assert_eq!(app.sync_target_refusal(), None, "it answered for this target");

        // Another target is another question.
        app.persist_setting("sync_folder_path", &home.join("elsewhere").display().to_string());
        app.load_data_from_vault();
        assert!(app.sync_target_refusal().is_some());

        // And the same target is taken.
        open_second(&mut app);
        let first = app.vaults.current_id();
        app.vaults.act_on(entry.id);
        for (key, value) in [("sync_enabled", "true"), ("sync_transport", "folder"), ("sync_folder_path", target.as_str())] {
            app.persist_setting(key, value);
        }
        app.vaults.act_back(first);
        app.persist_setting("sync_folder_path", &target);
        app.load_data_from_vault();
        assert!(app.sync_target_refusal().is_some());
    });
}

/// The error names what is wrong, and never lands on the setup screen.
#[test]
fn a_refused_file_says_which_kind_of_refusal() {
    let kind = |e: VaultError| {
        let ui = OpenVault::refused(Uuid::new_v4(), None, &e).vault_ui;
        assert_eq!(ui.state, VaultState::Loading);
        assert!(ui.open_error.is_some_and(|text| !text.is_empty()));
        (ui.open_files_lost, ui.open_corrupt, ui.open_read_only)
    };
    assert_eq!(kind(VaultError::KeyFileMissing), (true, false, false));
    assert_eq!(kind(VaultError::KeyFileMismatch), (true, false, false));
    assert_eq!(kind(VaultError::VaultFileMissing), (true, false, false));
    assert_eq!(kind(VaultError::Corrupt("x".into())), (false, true, false));
    assert_eq!(kind(VaultError::ReadOnly), (false, false, true));
}

/// The Windows lock arrives while the file is being encrypted.
#[test]
fn the_os_lock_waits_for_the_encryption() {
    own_process("convert::the_os_lock_waits_for_the_encryption", |_| {
        std::fs::create_dir_all(vault_file().parent().unwrap()).unwrap();
        drop(oryxis_vault::store::old_password_vault(&vault_file(), PASSWORD));
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
        let task = app.update(Message::Vault(VaultMessage::VaultUnlock));
        assert_eq!(state(&app), VaultState::Converting);
        let _ = app.update(Message::Settings(SettingsMessage::OsLocked));
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Locked);
    });
}
