//! What leaves the vault's file, or lies beside it: exports, old settings
//! and logs, a second program at the same file, another vault's dialog.

use super::convert::{converted, old_vault, readable, set_password, start_unlock, MARK};
use super::*;
use crate::app::{KeysMessage, ShareMessage};
use crate::state::{HostTransferMode, VaultPwOp};

/// Run `task` to its end, handing the app every message.
fn run(app: &mut Oryxis, task: Task<Message>) {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return;
    };
    let wait = Duration::from_secs(60);
    while let Some(action) = tokio::runtime::Handle::current()
        .block_on(async { tokio::time::timeout(wait, stream.next()).await.expect("the task never ended") })
    {
        if let iced_runtime::Action::Output(m) = action {
            let _ = app.update(m);
        }
    }
}

fn device_file() -> String {
    std::fs::read_to_string(oryxis_vault::device::installed().unwrap().path()).unwrap()
}

/// The save dialog is the system's: it stays up over the lock screen, and
/// whoever comes by can press Save.
#[test]
fn a_file_picked_behind_the_lock_screen_gets_nothing() {
    own_process("outside::a_file_picked_behind_the_lock_screen_gets_nothing", |home| {
        let (mut app, _) = unlocked_app();
        let owner = app.vaults.current_id();
        let text = home.join("transcript.txt");
        let write = |app: &mut Oryxis| {
            let message = ShareMessage::WriteExport {
                path: text.clone(),
                body: "what was on the screen".to_string().into(),
                done: |written| Message::Share(ShareMessage::ExportHostsCsvCompleted(written)),
            };
            let task = app.update(Message::ForVault(owner, Box::new(Message::Share(message))));
            run(app, task);
        };
        let key_file = home.join("id_ed25519");
        let generated = |app: &mut Oryxis| {
            app.vaults.cur_mut().keys_ui.generate_form.label = "new key".into();
            let task = app.update(Message::Keys(KeysMessage::GenerateKey));
            run(app, task);
            assert!(app.vaults.cur().keys_ui.generate_form.result.is_some());
        };
        let write_key = |app: &mut Oryxis| {
            let message = Message::Keys(KeysMessage::WriteGeneratedPrivateKey(key_file.clone()));
            let task = app.update(Message::ForVault(owner, Box::new(message)));
            run(app, task);
        };
        generated(&mut app);
        for lock in [VaultMessage::SoftLockVault, VaultMessage::LockVault] {
            app.gif_export.running = true;
            vault(&mut app, lock);
            write(&mut app);
            write_key(&mut app);
            assert!(!text.exists() && !key_file.exists());
            assert!(!app.gif_export.running, "the next export must not wait for this one");
            unlock(&mut app);
            assert_eq!(state(&app), VaultState::Unlocked);
        }
        generated(&mut app);
        write(&mut app);
        write_key(&mut app);
        assert_eq!(std::fs::read_to_string(&text).unwrap(), "what was on the screen");
        assert!(std::fs::read_to_string(&key_file).unwrap().contains("PRIVATE KEY"));
    });
}

/// The dialog of an open vault asks for a locked one's password: its misses
/// count with those of the lock screen, and its pause holds here.
#[test]
fn a_host_transfer_waits_like_the_lock_screen() {
    own_process("outside::a_host_transfer_waits_like_the_lock_screen", |home| {
        let (mut app, conn) = unlocked_app();
        let second = second_vault(&mut app, home);
        on_vault(&mut app, second, VaultMessage::LockVault);
        let _ = app.update(Message::MultiVault(MultiVaultMessage::ShowHostTransfer(
            vec![conn.id],
            HostTransferMode::Copy,
        )));
        let guess = |app: &mut Oryxis, password: &str| {
            let typed = MultiVaultMessage::HostTransferPasswordChanged(password.to_string().into());
            let _ = app.update(Message::MultiVault(typed));
            let task = app.update(Message::MultiVault(MultiVaultMessage::HostTransferSubmit));
            run(app, task);
            app.host_transfer.as_ref().and_then(|t| t.error.clone())
        };
        let wrong = crate::i18n::t("host_transfer_wrong_password");
        for n in 0..5 {
            assert_eq!(guess(&mut app, "wrong horse").as_deref(), Some(wrong), "guess {n}");
        }
        let waits = |app: &Oryxis| {
            app.vaults.all().find(|v| v.id == second).unwrap().vault_ui.unlock_wait(Instant::now()).is_some()
        };
        assert!(waits(&app), "its lock screen waits too");
        // Not even the right one is tried.
        let said = guess(&mut app, PASSWORD).expect("the dialog stays");
        assert!(said != wrong && app.host_transfer.is_some());
        app.vaults.act_on(second);
        app.vaults.cur_mut().vault_ui.retry_at = None;
        app.vaults.act_back(app.vaults.window_id());
        assert_eq!(guess(&mut app, PASSWORD), None);
        assert!(app.host_transfer.is_none(), "copied");
    });
}

/// `device.json` is plain. The command lines a version before kept there go
/// into the vault, and a custom theme's name never gets there.
#[test]
fn command_lines_and_theme_names_leave_the_plain_settings_file() {
    own_process("outside::command_lines_and_theme_names_leave_the_plain_settings_file", |home| {
        make_vault(&vault_file(), "web-01");
        let id = Uuid::new_v4();
        let list = serde_json::json!([{
            "id": id, "label": format!("{MARK} box"), "program": "ssh",
            "args": ["-i", format!("C:/keys/{MARK}"), format!("root@{MARK}.example.com")], "manual": true,
        }]);
        {
            let device = oryxis_vault::device::installed().unwrap();
            device.set("local_terminals", &list.to_string()).unwrap();
            device.set("local_terminal_default", &id.to_string()).unwrap();
        }
        assert!(device_file().contains(MARK), "or this test proves nothing");
        let (mut app, _) = Oryxis::boot();
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
        let ours = |app: &Oryxis| {
            let ov = app.vaults.cur();
            ov.local_terminals.as_ref().is_some_and(|l| l[0].id == id && l[0].args.len() == 3)
                && ov.local_terminal_default == Some(id)
        };
        assert!(ours(&app));
        assert!(!device_file().contains("local_terminal"));

        let store = app.vaults.cur().store.as_ref().unwrap();
        let colors = std::array::from_fn(|_| "#101010".to_string());
        let theme = oryxis_core::models::custom_ui_theme::CustomUiTheme::new(format!("{MARK} dark"), colors);
        store.save_custom_ui_theme(&theme).unwrap();
        app.persist_setting("app_theme", "Nord");
        assert!(device_file().contains("Nord"), "a built-in one the lock screen wears");
        app.persist_setting("app_theme", &theme.name);
        assert!(!device_file().contains("Nord"));
        app.persist_local_terminals();
        vault(&mut app, VaultMessage::LockVault);
        assert!(app.vaults.cur().local_terminals.is_none());
        assert_eq!(readable(home), Vec::<std::path::PathBuf>::new());
        unlock(&mut app);
        assert!(ours(&app));
    });
}

/// The default theme was called Termius: a vault that saved the name, for
/// the app, the terminal or one host, opens in the same colours and shows
/// the name it has now. A theme of the user's own by that name stays theirs.
#[test]
fn a_theme_saved_under_its_earlier_name_still_applies() {
    own_process("outside::a_theme_saved_under_its_earlier_name_still_applies", |_| {
        std::fs::create_dir_all(vault_file().parent().unwrap()).unwrap();
        let mut store = VaultStore::open(vault_file()).unwrap();
        store.set_master_password(PASSWORD).unwrap();
        let mut conn = Connection::new("web-01", "192.0.2.10");
        conn.terminal_theme = Some("Termius".into());
        store.save_connection(&conn, None).unwrap();
        store.set_setting("app_theme", "Termius").unwrap();
        store.set_setting("terminal_theme_override", "Termius").unwrap();
        drop(store);

        let (mut app, _) = Oryxis::boot();
        assert_eq!(crate::theme::AppTheme::active().name(), "Cryptimus");
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(app.vaults.cur().active_app_theme_name, "Cryptimus");
        assert_eq!(app.vaults.cur().terminal_theme_override.as_deref(), Some("Cryptimus"));
        let ours = oryxis_terminal::TerminalTheme::Cryptimus.palette().background;
        assert_ne!(ours, oryxis_terminal::TerminalTheme::HackerBlue.palette().background);
        assert_eq!(app.vaults.cur().terminal_palette.background, ours);
        app.vaults.cur_mut().terminal_theme_override = None;
        let host = app.vaults.cur().connections[0].clone();
        assert_eq!(app.resolve_terminal_palette_for_connection(&host).background, ours);
        assert_eq!(app.terminal_theme_name_now("Termius"), "Cryptimus");

        let own = oryxis_core::models::custom_terminal_theme::CustomTerminalTheme::new_default("Termius".to_string());
        app.vaults.cur_mut().custom_terminal_themes = vec![own];
        assert_eq!(app.terminal_theme_name_now("Termius"), "Termius");
    });
}

/// A debug log from before the encryption names the hosts in full; one
/// written now names none of what the vault holds, whoever wrote the line.
#[test]
fn the_debug_log_names_nothing() {
    own_process("outside::the_debug_log_names_nothing", |home| {
        old_vault(&vault_file());
        let log = crate::logging::log_path().unwrap();
        for file in [log.clone(), log.with_extension("log.old")] {
            std::fs::write(file, format!("connect {MARK}.example.com:22 as {MARK}\n")).unwrap();
        }
        crate::logging::enable().unwrap();
        let (mut app, _) = Oryxis::boot();
        let task = start_unlock(&mut app);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(readable(home), Vec::<std::path::PathBuf>::new());

        let mut conn = Connection::new("web-02", "192.0.2.20");
        conn.proxy = Some(oryxis_core::models::connection::ProxyConfig {
            proxy_type: oryxis_core::models::connection::ProxyType::Socks5,
            host: format!("{MARK}proxy"),
            port: 1080,
            username: Some(format!("{MARK}user")),
            password: None,
        });
        app.vaults.cur().store.as_ref().unwrap().save_connection(&conn, None).unwrap();
        app.load_data_from_vault();
        let _ = app.update(Message::NoOp);
        use std::io::Write as _;
        // As the subscriber does it: a line at a time.
        let line = format!("resolve {MARK}proxy:1080 for {MARK}user failed\n");
        crate::logging::DebugFileWriter.write_all(line.as_bytes()).unwrap();
        assert!(std::fs::read_to_string(&log).unwrap().contains("resolve"));
        assert_eq!(readable(home), Vec::<std::path::PathBuf>::new());
    });
}

/// Another program has the file: nothing of the vault is deleted, and the
/// screen says why.
#[cfg(windows)]
#[test]
fn a_vault_in_use_is_not_half_destroyed() {
    own_process("outside::a_vault_in_use_is_not_half_destroyed", |_| {
        let (mut app, _) = unlocked_app();
        vault(&mut app, VaultMessage::LockVault);
        let mut other = VaultStore::open(vault_file()).unwrap();
        other.unlock(PASSWORD).unwrap();
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::Locked);
        assert_eq!(app.vaults.cur().vault_ui.error.as_deref(), Some(crate::i18n::t("vault_destroy_busy")));
        drop(other);
        unlock(&mut app);
        assert_eq!(app.vaults.cur().connections.len(), 1);

        vault(&mut app, VaultMessage::LockVault);
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::NeedSetup, "{:?}", app.vaults.cur().vault_ui.error);
    });
}

const EDIT: &[u8] = b"zqxMARK hours of work";

/// Every readable copy of the edited remote file.
fn plain_edits() -> usize {
    let mut found = 0;
    let mut dirs = vec![edits_of(std::process::id())];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.path().is_dir() {
                dirs.push(entry.path());
            } else if std::fs::read(entry.path()).is_ok_and(|b| b == EDIT) {
                found += 1;
            }
        }
    }
    found
}

/// A remote file edited here and not sent back yet.
pub(super) fn unsent_edit(app: &Oryxis) {
    let path = crate::edit_copies::place("nginx.conf");
    crate::edit_copies::begin(app.vaults.current_id(), &path, "nginx.conf").unwrap();
    std::fs::write(&path, b"downloaded").unwrap();
    crate::edit_copies::uploaded(&path, std::fs::metadata(&path).unwrap().modified().unwrap());
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(&path, EDIT).unwrap();
    assert_eq!(plain_edits(), 1);
}

/// The file is encrypted, and the app goes before it heard of it.
#[test]
fn an_edit_survives_a_quit_during_the_encryption() {
    own_process("outside::an_edit_survives_a_quit_during_the_encryption", |_| {
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultSkipPassword);
        unsent_edit(&app);
        let task = set_password(&mut app, VaultPwOp::SetUser);
        assert_eq!((state(&app), plain_edits()), (VaultState::Converting, 0));
        let _ = yields(task);
        crate::lock_outside::on_exit(&app);
        drop(app);
        let (mut app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Locked);
        unlock(&mut app);
        assert_eq!((state(&app), plain_edits()), (VaultState::Unlocked, 1));
    });
}

/// A new password is a new key: a key file copied before opens nothing, and
/// what lies sealed beside the vault still comes back. When the file is in
/// use the old password stands.
#[test]
fn a_changed_password_leaves_the_old_key_file_worthless() {
    own_process("outside::a_changed_password_leaves_the_old_key_file_worthless", |home| {
        let (mut app, conn) = unlocked_app();
        let key = |file: &Path| std::path::PathBuf::from(format!("{}.key", file.display()));
        let old = home.join("old").join("vault.db");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::copy(key(&vault_file()), key(&old)).unwrap();
        unsent_edit(&app);

        const NEW: &str = "another long password";
        let change = |app: &mut Oryxis| {
            app.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(NEW.into());
            let done = VaultMessage::VaultKdfCalibrated(VaultPwOp::Change, oryxis_vault::KdfParams::DEFAULT);
            let task = app.update(Message::Vault(done));
            let _ = converted(app, task);
        };
        #[cfg(windows)]
        {
            let mut other = VaultStore::open(vault_file()).unwrap();
            other.unlock(PASSWORD).unwrap();
            change(&mut app);
            assert!(app.error_dialog.take().is_some(), "said so");
            assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
            other.lock();
            drop(other);
            VaultStore::open(vault_file()).unwrap().unlock(PASSWORD).unwrap();
        }
        change(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
        assert_eq!(plain_edits(), 1);
        assert_eq!(app.vaults.cur().connections[0].id, conn.id);
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(plain_edits(), 0);

        std::fs::copy(vault_file(), &old).unwrap();
        let copy = VaultStore::open(&old).and_then(|mut s| s.unlock(PASSWORD));
        assert!(copy.is_err(), "the old key file still opens the vault");
        type_password(&mut app, NEW);
        assert_eq!((state(&app), plain_edits()), (VaultState::Unlocked, 1));
    });
}

/// Another program holds the file while the app starts: it waits and says
/// so, and a try after the other is done opens it.
#[test]
fn a_busy_vault_opens_once_it_is_free() {
    own_process("outside::a_busy_vault_opens_once_it_is_free", |_| {
        make_vault(&vault_file(), "web-01");
        let (mut app, _) = Oryxis::boot();
        let id = app.vaults.current_id();
        app.vaults.insert(OpenVault::refused(id, Some(vault_file()), &oryxis_vault::VaultError::SealBusy));
        assert!(app.vaults.cur().vault_ui.open_busy);
        let _ = app.view();
        vault(&mut app, VaultMessage::RetryVaultOpen);
        assert_eq!(state(&app), VaultState::Locked);
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
    });
}

/// The password was removed by another window while this one was locked:
/// whatever is typed opens the vault, and the app knows it has none.
#[test]
fn a_password_removed_elsewhere_is_not_asked_for() {
    own_process("outside::a_password_removed_elsewhere_is_not_asked_for", |_| {
        let (mut app, _) = unlocked_app();
        vault(&mut app, VaultMessage::LockVault);
        let mut other = VaultStore::open(vault_file()).unwrap();
        other.unlock(PASSWORD).unwrap();
        other.remove_user_password().unwrap();
        drop(other);
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
        assert!(!app.vaults.cur().vault_ui.has_user_password);
    });
}

#[test]
fn a_password_set_in_the_settings_takes_the_old_debug_log_away() {
    own_process("outside::a_password_set_in_the_settings_takes_the_old_debug_log_away", |_| {
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultSkipPassword);
        let log = crate::logging::log_path().unwrap();
        let files = [log.clone(), log.with_extension("log.old")];
        for file in &files {
            std::fs::write(file, "connect web-01.example.com:22\n").unwrap();
        }
        let task = set_password(&mut app, VaultPwOp::SetUser);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked);
        for file in &files {
            let left = std::fs::read_to_string(file).unwrap_or_default();
            assert!(!left.contains("web-01"), "{}", file.display());
        }
    });
}

/// A backup tool's hard link: the vault is still readable under that name,
/// and only the user can find it.
#[test]
fn a_second_name_of_the_old_file_is_said() {
    own_process("outside::a_second_name_of_the_old_file_is_said", |home| {
        old_vault(&vault_file());
        std::fs::hard_link(vault_file(), home.join("snapshot.db")).unwrap();
        let (mut app, _) = Oryxis::boot();
        let task = start_unlock(&mut app);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Unlocked);
        let said = app.error_dialog.as_ref().map(|d| d.body.clone()).unwrap_or_default();
        assert!(said.contains(crate::i18n::t("vault_plain_link_body")), "{said:?}");
        assert!(VaultStore::open(home.join("snapshot.db")).unwrap().unlock(PASSWORD).is_ok(), "the copy is whole");
    });
}

/// The lock came while the file was encrypted, and the app went after it:
/// the next unlock says it, once.
#[test]
fn a_second_name_of_the_old_file_is_said_after_a_lock_too() {
    own_process("outside::a_second_name_of_the_old_file_is_said_after_a_lock_too", |home| {
        old_vault(&vault_file());
        std::fs::hard_link(vault_file(), home.join("snapshot.db")).unwrap();
        let said = |app: &mut Oryxis| {
            let dialog = app.error_dialog.take();
            dialog.is_some_and(|d| d.body.contains(crate::i18n::t("vault_plain_link_body")))
        };
        let (mut app, _) = Oryxis::boot();
        let task = start_unlock(&mut app);
        assert_eq!(state(&app), VaultState::Converting);
        vault(&mut app, VaultMessage::SoftLockVault);
        let _ = converted(&mut app, task);
        assert_eq!(state(&app), VaultState::Locked);
        assert!(!said(&mut app), "nothing over the lock screen");
        crate::lock_outside::on_exit(&app);
        drop(app);
        let (mut app, _) = Oryxis::boot();
        for expected in [true, false] {
            unlock(&mut app);
            assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
            assert_eq!(said(&mut app), expected);
            vault(&mut app, VaultMessage::LockVault);
        }
    });
}

/// A passphrase from before the ten characters goes on working, and the
/// settings say what it is worth.
#[test]
fn a_short_stored_sync_passphrase_is_said() {
    own_process("outside::a_short_stored_sync_passphrase_is_said", |_| {
        let (mut app, _) = unlocked_app();
        for (passphrase, weak) in [("short", true), ("long enough by now", false)] {
            app.vaults.cur().store.as_ref().unwrap().set_sync_sftp_passphrase(passphrase).unwrap();
            app.load_data_from_vault();
            assert!(app.vaults.cur().sync.passphrase_known);
            assert_eq!(app.vaults.cur().sync.passphrase_weak, weak, "{passphrase}");
            assert_eq!(app.sync_passphrase_weak_hint().is_some(), weak);
            let key = app.sync_round_passphrase(crate::dispatch_sync::SyncRoundTrigger::Auto).unwrap();
            assert!(key.may_start_group(), "it keeps working");
        }
    });
}

/// The system's save dialog stays up over the lock screen: what it picks
/// goes back to the app in a message, which a locked vault drops
/// (`a_file_picked_behind_the_lock_screen_gets_nothing`).
#[test]
fn no_save_dialog_writes_by_itself() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut writing = Vec::new();
    let mut dirs = vec![root.clone()];
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            for (at, _) in lines.iter().enumerate().filter(|(_, l)| l.contains(".save_file()")) {
                let after = lines[at..].iter().take(12);
                if after.clone().any(|l| l.contains("fs::write(") || l.contains("write_export_file(")) {
                    writing.push(path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    // An export file is encrypted under its own password.
    writing.retain(|p| p != "lock_tests/outside.rs");
    assert_eq!(writing, ["dispatch_share.rs"]);
}
